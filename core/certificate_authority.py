
"""
====================================================================
SAR-Sec FANET
Certificate Authority (CA)
====================================================================

Research:
An Efficient Security Protocol for Search and Rescue
Flying Ad Hoc Networks Applications.

Purpose:
    Establish a trusted certificate authority for SAR-Sec entities.

Responsibilities:
    - Generate and maintain the root CA signing key
    - Create a self-signed root certificate
    - Issue X.509 certificates to UAVs and GCS entities
    - Validate certificate signatures
    - Validate certificate identity and validity periods
    - Maintain certificate revocation records
    - Persist certificates and CA private-key material securely

Cryptographic design:
    Signature algorithm: ECDSA with SECP256R1
    Hash algorithm:      SHA-256
    Certificate format:  X.509
    Private-key format:  PKCS8 PEM
    Private-key storage: Encrypted SecureStore

IMPORTANT:
    - CA signing keys are separate from ECDH session keys.
    - Certificate validation does not replace message-level
      authentication or authorization.
    - The root CA private key must remain protected.
    - Revocation records must be checked during authentication.

====================================================================
"""

import logging
import re
import threading

from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Union

from cryptography import x509

from cryptography.exceptions import InvalidSignature

from cryptography.hazmat.primitives import hashes, serialization

from cryptography.hazmat.primitives.asymmetric import ec

from cryptography.x509.oid import (
    ExtendedKeyUsageOID,
    NameOID
)

from core.secure_store import (
    SecureStore,
    SecureStoreError,
    SecureStoreNotFoundError
)


logger = logging.getLogger(__name__)


# ================================================================
# CONSTANTS
# ================================================================

CA_PRIVATE_KEY_ID = "SAR-SEC-ROOT-CA-PRIVATE-KEY"

CA_CERTIFICATE_ID = "SAR-SEC-ROOT-CA"

CA_KEY_NAMESPACE = "ca_private_keys"

CERTIFICATE_NAMESPACE = "certificates"

CERTIFICATE_METADATA_NAMESPACE = "certificate_metadata"

REVOCATION_NAMESPACE = "revocations"

DEFAULT_CA_VALIDITY_DAYS = 3650

DEFAULT_CERTIFICATE_VALIDITY_DAYS = 365

MAX_CERTIFICATE_VALIDITY_DAYS = 825


# ================================================================
# EXCEPTIONS
# ================================================================

class CertificateAuthorityError(Exception):
    """Base exception for Certificate Authority operations."""


class CAInitializationError(CertificateAuthorityError):
    """Raised when the CA cannot initialize."""


class CertificateIssuanceError(CertificateAuthorityError):
    """Raised when certificate issuance fails."""


class CertificateValidationError(CertificateAuthorityError):
    """Raised when certificate validation fails."""


class CertificateRevocationError(CertificateAuthorityError):
    """Raised when certificate revocation fails."""


class CertificateStorageError(CertificateAuthorityError):
    """Raised when certificate storage fails."""


# ================================================================
# CONFIGURATION
# ================================================================

class CertificateAuthorityConfig:
    """Configuration for the SAR-Sec Certificate Authority."""

    def __init__(
        self,
        ca_name: str = "SAR-Sec Root Certificate Authority",
        organization: str = "SAR-Sec FANET",
        country: str = "KE",
        ca_validity_days: int = DEFAULT_CA_VALIDITY_DAYS,
        certificate_validity_days: int = DEFAULT_CERTIFICATE_VALIDITY_DAYS
    ):

        if not isinstance(ca_name, str) or not ca_name.strip():
            raise ValueError("CA name cannot be empty.")

        if not isinstance(organization, str) or not organization.strip():
            raise ValueError("Organization cannot be empty.")

        if (
            not isinstance(country, str)
            or not re.fullmatch(r"[A-Z]{2}", country)
        ):
            raise ValueError("Country must be a two-letter uppercase code.")

        if (
            isinstance(ca_validity_days, bool)
            or not isinstance(ca_validity_days, int)
            or ca_validity_days <= 0
        ):
            raise ValueError("CA validity must be a positive integer.")

        if (
            isinstance(certificate_validity_days, bool)
            or not isinstance(certificate_validity_days, int)
            or not 1 <= certificate_validity_days
            <= MAX_CERTIFICATE_VALIDITY_DAYS
        ):
            raise ValueError(
                "Certificate validity must be between 1 and "
                f"{MAX_CERTIFICATE_VALIDITY_DAYS} days."
            )

        self.ca_name = ca_name.strip()
        self.organization = organization.strip()
        self.country = country
        self.ca_validity_days = ca_validity_days
        self.certificate_validity_days = certificate_validity_days


# ================================================================
# CERTIFICATE AUTHORITY
# ================================================================

class CertificateAuthority:
    """
    SAR-Sec root Certificate Authority.

    The CA signs identity certificates for authorized FANET entities.

    The CA signing key and root certificate are persisted in
    SecureStore. Existing CA material is loaded when available.

    The supplied SecureStore must remain available for the
    lifetime of this object.
    """

    def __init__(
        self,
        secure_store: SecureStore,
        config: Optional[CertificateAuthorityConfig] = None
    ):

        if not isinstance(secure_store, SecureStore):
            raise CAInitializationError(
                "A valid SecureStore instance is required."
            )

        self.store = secure_store

        self.config = (
            config or CertificateAuthorityConfig()
        )

        self._lock = threading.RLock()

        self._private_key = None

        self._root_certificate = None

        self._initialize_ca()

    # ============================================================
    # TIME UTILITIES
    # ============================================================

    @staticmethod
    def _utc_now():
        """
        Return a naive UTC datetime for compatibility with
        X.509 certificate builder APIs.
        """

        return datetime.now(timezone.utc).replace(
            tzinfo=None
        )

    @staticmethod
    def _certificate_not_before(certificate):
        """Return certificate start time as an aware UTC datetime."""

        if hasattr(certificate, "not_valid_before_utc"):
            return certificate.not_valid_before_utc

        return certificate.not_valid_before.replace(
            tzinfo=timezone.utc
        )

    @staticmethod
    def _certificate_not_after(certificate):
        """Return certificate expiry as an aware UTC datetime."""

        if hasattr(certificate, "not_valid_after_utc"):
            return certificate.not_valid_after_utc

        return certificate.not_valid_after.replace(
            tzinfo=timezone.utc
        )

    # ============================================================
    # IDENTITY VALIDATION
    # ============================================================

    @staticmethod
    def _validate_identity(identity_id: str) -> None:
        """
        Validate a FANET entity identifier.

        Supported examples:
            UAV-001
            UAV-002
            GCS-001
            AUTH-SERVER
        """

        if (
            not isinstance(identity_id, str)
            or not re.fullmatch(
                r"[A-Za-z0-9._:-]{1,128}",
                identity_id
            )
        ):
            raise CertificateValidationError(
                "Invalid entity identity."
            )

    # ============================================================
    # PUBLIC KEY VALIDATION
    # ============================================================

    @staticmethod
    def _validate_public_key(public_key) -> None:
        """Ensure the supplied public key is P-256."""

        if not isinstance(
            public_key,
            ec.EllipticCurvePublicKey
        ):
            raise CertificateIssuanceError(
                "An ECC public key is required."
            )

        if not isinstance(
            public_key.curve,
            ec.SECP256R1
        ):
            raise CertificateIssuanceError(
                "Only SECP256R1 public keys are supported."
            )

    # ============================================================
    # ROOT CA INITIALIZATION
    # ============================================================

    def _initialize_ca(self) -> None:
        """
        Load existing CA material or create a new root CA.

        A partial existing CA state is treated as an error.
        The CA must never silently generate a replacement signing
        key when an existing root certificate is present.
        """

        with self._lock:

            try:

                private_key_exists = self.store.exists(
                    CA_PRIVATE_KEY_ID,
                    namespace=CA_KEY_NAMESPACE
                )

                certificate_exists = self.store.exists(
                    CA_CERTIFICATE_ID,
                    namespace=CERTIFICATE_NAMESPACE
                )

                if private_key_exists and certificate_exists:

                    self._load_existing_ca()

                    logger.info(
                        "Existing SAR-Sec root CA loaded."
                    )

                elif not private_key_exists and not certificate_exists:

                    self._create_root_ca()

                    logger.info(
                        "New SAR-Sec root CA created."
                    )

                else:

                    raise CAInitializationError(
                        "Incomplete CA state detected. "
                        "Both the root certificate and private key "
                        "must exist together."
                    )

            except CAInitializationError:
                raise

            except SecureStoreError as exc:

                raise CAInitializationError(
                    "Unable to access CA material in secure storage."
                ) from exc

    # ============================================================
    # ROOT CA CREATION
    # ============================================================

    def _create_root_ca(self) -> None:
        """Generate a new P-256 root CA key and self-signed certificate."""

        try:

            private_key = ec.generate_private_key(
                ec.SECP256R1()
            )

            subject = x509.Name([
                x509.NameAttribute(
                    NameOID.COUNTRY_NAME,
                    self.config.country
                ),
                x509.NameAttribute(
                    NameOID.ORGANIZATION_NAME,
                    self.config.organization
                ),
                x509.NameAttribute(
                    NameOID.COMMON_NAME,
                    self.config.ca_name
                )
            ])

            now = self._utc_now()

            builder = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(subject)
                .public_key(private_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(
                    now - timedelta(minutes=5)
                )
                .not_valid_after(
                    now + timedelta(
                        days=self.config.ca_validity_days
                    )
                )
                .add_extension(
                    x509.BasicConstraints(
                        ca=True,
                        path_length=0
                    ),
                    critical=True
                )
                .add_extension(
                    x509.KeyUsage(
                        digital_signature=True,
                        content_commitment=False,
                        key_encipherment=False,
                        data_encipherment=False,
                        key_agreement=False,
                        key_cert_sign=True,
                        crl_sign=True,
                        encipher_only=False,
                        decipher_only=False
                    ),
                    critical=True
                )
                .add_extension(
                    x509.SubjectKeyIdentifier.from_public_key(
                        private_key.public_key()
                    ),
                    critical=False
                )
            )

            root_certificate = builder.sign(
                private_key=private_key,
                algorithm=hashes.SHA256()
            )

            private_pem = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            )

            certificate_pem = root_certificate.public_bytes(
                serialization.Encoding.PEM
            )

            # SecureStore encrypts both records at rest.
            self.store.put_secret(
                CA_PRIVATE_KEY_ID,
                private_pem,
                namespace=CA_KEY_NAMESPACE
            )

            try:

                self.store.store_certificate(
                    CA_CERTIFICATE_ID,
                    certificate_pem,
                    namespace=CERTIFICATE_NAMESPACE
                )

            except Exception:

                self.store.delete(
                    CA_PRIVATE_KEY_ID,
                    namespace=CA_KEY_NAMESPACE
                )

                raise

            self._private_key = private_key

            self._root_certificate = root_certificate

        except CertificateAuthorityError:
            raise

        except Exception as exc:

            raise CAInitializationError(
                "Root CA generation failed."
            ) from exc

    # ============================================================
    # EXISTING CA LOADING
    # ============================================================

    def _load_existing_ca(self) -> None:
        """Load and verify existing root CA material."""

        try:

            private_pem = self.store.get_secret(
                CA_PRIVATE_KEY_ID,
                namespace=CA_KEY_NAMESPACE
            )

            certificate_pem = self.store.get_certificate(
                CA_CERTIFICATE_ID,
                namespace=CERTIFICATE_NAMESPACE
            )

            private_key = serialization.load_pem_private_key(
                private_pem,
                password=None
            )

            root_certificate = x509.load_pem_x509_certificate(
                certificate_pem
            )

            if not isinstance(
                private_key,
                ec.EllipticCurvePrivateKey
            ):
                raise CAInitializationError(
                    "Stored CA private key is not an ECC key."
                )

            if not isinstance(
                private_key.curve,
                ec.SECP256R1
            ):
                raise CAInitializationError(
                    "Stored CA key uses an unsupported curve."
                )

            self._verify_certificate_signature(
                root_certificate,
                private_key.public_key()
            )

            if (
                private_key.public_key().public_numbers()
                != root_certificate.public_key().public_numbers()
            ):
                raise CAInitializationError(
                    "Root certificate and private key do not match."
                )

            self._validate_root_constraints(
                root_certificate
            )

            self._private_key = private_key

            self._root_certificate = root_certificate

        except CAInitializationError:
            raise

        except Exception as exc:

            raise CAInitializationError(
                "Unable to load existing root CA material."
            ) from exc

    # ============================================================
    # CERTIFICATE SIGNATURE VERIFICATION
    # ============================================================

    @staticmethod
    def _verify_certificate_signature(
        certificate: x509.Certificate,
        issuer_public_key
    ) -> None:
        """Verify an ECDSA-signed X.509 certificate."""

        if not isinstance(
            issuer_public_key,
            ec.EllipticCurvePublicKey
        ):
            raise CertificateValidationError(
                "Unsupported issuer public key."
            )

        try:

            issuer_public_key.verify(
                certificate.signature,
                certificate.tbs_certificate_bytes,
                ec.ECDSA(certificate.signature_hash_algorithm)
            )

        except InvalidSignature as exc:

            raise CertificateValidationError(
                "Certificate signature verification failed."
            ) from exc

    # ============================================================
    # ROOT CA CONSTRAINT VALIDATION
    # ============================================================

    def _validate_root_constraints(
        self,
        certificate: x509.Certificate
    ) -> None:
        """Check that the stored root certificate is a valid CA."""

        try:

            constraints = certificate.extensions.get_extension_for_class(
                x509.BasicConstraints
            ).value

            key_usage = certificate.extensions.get_extension_for_class(
                x509.KeyUsage
            ).value

            if not constraints.ca:
                raise CAInitializationError(
                    "Root certificate is not marked as a CA."
                )

            if not key_usage.key_cert_sign:
                raise CAInitializationError(
                    "Root certificate lacks certificate-signing permission."
                )

            if certificate.subject != certificate.issuer:
                raise CAInitializationError(
                    "Root certificate is not self-issued."
                )

        except x509.ExtensionNotFound as exc:

            raise CAInitializationError(
                "Root certificate is missing required CA extensions."
            ) from exc

    # ============================================================
    # ROOT CERTIFICATE ACCESS
    # ============================================================

    def get_root_certificate(self) -> bytes:
        """Return the root certificate in PEM format."""

        if self._root_certificate is None:
            raise CAInitializationError(
                "Root CA is not initialized."
            )

        return self._root_certificate.public_bytes(
            serialization.Encoding.PEM
        )

    def get_root_fingerprint(self) -> str:
        """Return the root certificate SHA-256 fingerprint."""

        return self._root_certificate.fingerprint(
            hashes.SHA256()
        ).hex()

    # ============================================================
    # CERTIFICATE ISSUANCE
    # ============================================================

    def issue_certificate(
        self,
        identity_id: str,
        public_key: Union[
            ec.EllipticCurvePublicKey,
            bytes
        ],
        validity_days: Optional[int] = None
    ) -> bytes:
        """
        Issue a signed X.509 identity certificate.

        The caller supplies the entity's public signing key.

        The entity's private key is never transferred to the CA.

        Returns:
            PEM-encoded X.509 certificate.
        """

        self._validate_identity(
            identity_id
        )

        if isinstance(public_key, bytes):

            try:

                public_key = serialization.load_pem_public_key(
                    public_key
                )

            except Exception as exc:

                raise CertificateIssuanceError(
                    "Unable to load supplied public key."
                ) from exc

        self._validate_public_key(
            public_key
        )

        if validity_days is None:

            validity_days = (
                self.config.certificate_validity_days
            )

        if (
            isinstance(validity_days, bool)
            or not isinstance(validity_days, int)
            or not 1 <= validity_days <= MAX_CERTIFICATE_VALIDITY_DAYS
        ):

            raise CertificateIssuanceError(
                "Invalid certificate validity period."
            )

        with self._lock:

            try:

                subject = x509.Name([
                    x509.NameAttribute(
                        NameOID.COUNTRY_NAME,
                        self.config.country
                    ),
                    x509.NameAttribute(
                        NameOID.ORGANIZATION_NAME,
                        self.config.organization
                    ),
                    x509.NameAttribute(
                        NameOID.COMMON_NAME,
                        identity_id
                    )
                ])

                now = self._utc_now()

                certificate_builder = (
                    x509.CertificateBuilder()
                    .subject_name(subject)
                    .issuer_name(
                        self._root_certificate.subject
                    )
                    .public_key(public_key)
                    .serial_number(
                        x509.random_serial_number()
                    )
                    .not_valid_before(
                        now - timedelta(minutes=5)
                    )
                    .not_valid_after(
                        now + timedelta(days=validity_days)
                    )
                    .add_extension(
                        x509.BasicConstraints(
                            ca=False,
                            path_length=None
                        ),
                        critical=True
                    )
                    .add_extension(
                        x509.KeyUsage(
                            digital_signature=True,
                            content_commitment=False,
                            key_encipherment=False,
                            data_encipherment=False,
                            key_agreement=False,
                            key_cert_sign=False,
                            crl_sign=False,
                            encipher_only=False,
                            decipher_only=False
                        ),
                        critical=True
                    )
                    .add_extension(
                        x509.ExtendedKeyUsage([
                            ExtendedKeyUsageOID.CLIENT_AUTH
                        ]),
                        critical=False
                    )
                    .add_extension(
                        x509.SubjectAlternativeName([
                            x509.UniformResourceIdentifier(
                                f"urn:sar-sec:entity:{identity_id}"
                            )
                        ]),
                        critical=False
                    )
                    .add_extension(
                        x509.SubjectKeyIdentifier.from_public_key(
                            public_key
                        ),
                        critical=False
                    )
                    .add_extension(
                        x509.AuthorityKeyIdentifier.from_issuer_public_key(
                            self._private_key.public_key()
                        ),
                        critical=False
                    )
                )

                certificate = certificate_builder.sign(
                    private_key=self._private_key,
                    algorithm=hashes.SHA256()
                )

                certificate_pem = certificate.public_bytes(
                    serialization.Encoding.PEM
                )

                certificate_id = format(
                    certificate.serial_number,
                    "x"
                )

                metadata = {
                    "certificate_id": certificate_id,
                    "identity_id": identity_id,
                    "serial_number": certificate.serial_number,
                    "issuer": self.config.ca_name,
                    "issued_at": now.timestamp(),
                    "expires_at": (
                        now + timedelta(days=validity_days)
                    ).timestamp(),
                    "status": "active",
                    "fingerprint_sha256": certificate.fingerprint(
                        hashes.SHA256()
                    ).hex()
                }

                # Store the certificate.
                self.store.store_certificate(
                    certificate_id,
                    certificate_pem,
                    namespace=CERTIFICATE_NAMESPACE
                )

                try:

                    self.store.put_record(
                        certificate_id,
                        metadata,
                        namespace=CERTIFICATE_METADATA_NAMESPACE
                    )

                except Exception:

                    self.store.delete(
                        certificate_id,
                        namespace=CERTIFICATE_NAMESPACE
                    )

                    raise

                logger.info(
                    "Certificate issued for entity %s.",
                    identity_id
                )

                return certificate_pem

            except CertificateAuthorityError:
                raise

            except Exception as exc:

                raise CertificateIssuanceError(
                    "Certificate issuance failed."
                ) from exc

    # ============================================================
    # CERTIFICATE LOADING
    # ============================================================

    @staticmethod
    def load_certificate(
        certificate_data: bytes
    ) -> x509.Certificate:
        """Load an X.509 certificate from PEM bytes."""

        if not isinstance(certificate_data, bytes):
            raise CertificateValidationError(
                "Certificate data must be bytes."
            )

        try:

            return x509.load_pem_x509_certificate(
                certificate_data
            )

        except Exception as exc:

            raise CertificateValidationError(
                "Invalid PEM certificate."
            ) from exc

    # ============================================================
    # CERTIFICATE IDENTITY
    # ============================================================

    @staticmethod
    def get_certificate_identity(
        certificate: x509.Certificate
    ) -> str:
        """Extract and validate the certificate's entity identity."""

        try:

            common_name = certificate.subject.get_attributes_for_oid(
                NameOID.COMMON_NAME
            )

            if not common_name:
                raise CertificateValidationError(
                    "Certificate has no common name."
                )

            identity_id = common_name[0].value

            CertificateAuthority._validate_identity(
                identity_id
            )

            san = certificate.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value

            expected_uri = f"urn:sar-sec:entity:{identity_id}"

            if expected_uri not in san.get_values_for_type(
                x509.UniformResourceIdentifier
            ):
                raise CertificateValidationError(
                    "Certificate identity SAN does not match its subject."
                )

            return identity_id

        except x509.ExtensionNotFound as exc:

            raise CertificateValidationError(
                "Certificate is missing its identity SAN."
            ) from exc

    # ============================================================
    # CERTIFICATE REVOCATION CHECK
    # ============================================================

    def is_revoked(
        self,
        certificate_serial: int
    ) -> bool:
        """Check whether a certificate serial number is revoked."""

        if (
            isinstance(certificate_serial, bool)
            or not isinstance(certificate_serial, int)
            or certificate_serial <= 0
        ):
            raise CertificateValidationError(
                "Invalid certificate serial number."
            )

        serial_id = format(
            certificate_serial,
            "x"
        )

        return self.store.exists(
            serial_id,
            namespace=REVOCATION_NAMESPACE
        )

    # ============================================================
    # CERTIFICATE VALIDATION
    # ============================================================

    def validate_certificate_or_raise(
        self,
        certificate_data: bytes,
        expected_identity: Optional[str] = None
    ) -> bool:
        """
        Fully validate a certificate issued by this CA.

        Checks:
            - PEM parsing
            - Issuer identity
            - CA signature
            - Certificate validity period
            - Certificate identity
            - BasicConstraints
            - KeyUsage
            - Revocation status
            - Optional expected identity

        Raises CertificateValidationError on failure.
        """

        certificate = self.load_certificate(
            certificate_data
        )

        if certificate.issuer != self._root_certificate.subject:

            raise CertificateValidationError(
                "Certificate issuer is not the trusted root CA."
            )

        self._verify_certificate_signature(
            certificate,
            self._root_certificate.public_key()
        )

        now = datetime.now(timezone.utc)

        not_before = self._certificate_not_before(
            certificate
        )

        not_after = self._certificate_not_after(
            certificate
        )

        if now < not_before:

            raise CertificateValidationError(
                "Certificate is not yet valid."
            )

        if now >= not_after:

            raise CertificateValidationError(
                "Certificate has expired."
            )

        try:

            constraints = certificate.extensions.get_extension_for_class(
                x509.BasicConstraints
            ).value

            usage = certificate.extensions.get_extension_for_class(
                x509.KeyUsage
            ).value

            if constraints.ca:

                raise CertificateValidationError(
                    "An end-entity certificate was expected."
                )

            if not usage.digital_signature:

                raise CertificateValidationError(
                    "Certificate is not permitted for digital signatures."
                )

        except x509.ExtensionNotFound as exc:

            raise CertificateValidationError(
                "Certificate is missing required extensions."
            ) from exc

        identity_id = self.get_certificate_identity(
            certificate
        )

        if (
            expected_identity is not None
            and identity_id != expected_identity
        ):

            raise CertificateValidationError(
                "Certificate identity does not match the expected entity."
            )

        if self.is_revoked(
            certificate.serial_number
        ):

            raise CertificateValidationError(
                "Certificate has been revoked."
            )

        return True

    def validate_certificate(
        self,
        certificate_data: bytes,
        expected_identity: Optional[str] = None
    ) -> bool:
        """
        Validate a certificate.

        Returns:
            True if valid.
            False if invalid.

        Use validate_certificate_or_raise() when the caller
        needs the specific validation failure.
        """

        try:

            return self.validate_certificate_or_raise(
                certificate_data,
                expected_identity
            )

        except (
            CertificateValidationError,
            CertificateStorageError,
            SecureStoreError
        ):

            return False

    # ============================================================
    # CERTIFICATE REVOCATION
    # ============================================================

    def revoke_certificate(
        self,
        certificate_data: bytes,
        reason: str
    ) -> bool:
        """
        Revoke a certificate issued by this CA.

        Revocation records are retained in SecureStore.

        This is an application-level revocation registry.
        It is not a published X.509 CRL or OCSP responder.
        """

        if (
            not isinstance(reason, str)
            or not reason.strip()
            or len(reason) > 512
        ):

            raise CertificateRevocationError(
                "A valid revocation reason is required."
            )

        certificate = self.load_certificate(
            certificate_data
        )

        # Ensure this CA issued the certificate.
        if certificate.issuer != self._root_certificate.subject:

            raise CertificateRevocationError(
                "Cannot revoke a certificate issued by another CA."
            )

        self._verify_certificate_signature(
            certificate,
            self._root_certificate.public_key()
        )

        serial_id = format(
            certificate.serial_number,
            "x"
        )

        with self._lock:

            if self.is_revoked(
                certificate.serial_number
            ):
                return False

            revocation_record = {
                "serial_number": certificate.serial_number,
                "identity_id": self.get_certificate_identity(
                    certificate
                ),
                "revoked_at": datetime.now(
                    timezone.utc
                ).timestamp(),
                "reason": reason.strip()
            }

            try:

                self.store.put_record(
                    serial_id,
                    revocation_record,
                    namespace=REVOCATION_NAMESPACE
                )

                metadata = None

                try:

                    metadata = self.store.get_record(
                        serial_id,
                        namespace=CERTIFICATE_METADATA_NAMESPACE
                    )

                except SecureStoreNotFoundError:
                    pass

                if metadata is not None:

                    metadata["status"] = "revoked"

                    metadata["revoked_at"] = (
                        revocation_record["revoked_at"]
                    )

                    metadata["revocation_reason"] = reason.strip()

                    self.store.put_record(
                        serial_id,
                        metadata,
                        namespace=CERTIFICATE_METADATA_NAMESPACE
                    )

                logger.warning(
                    "Certificate serial %s revoked.",
                    serial_id
                )

                return True

            except SecureStoreError as exc:

                raise CertificateRevocationError(
                    "Certificate revocation failed."
                ) from exc

    # ============================================================
    # CERTIFICATE RETRIEVAL
    # ============================================================

    def get_certificate(
        self,
        certificate_id: str
    ) -> bytes:
        """Retrieve a stored certificate by its serial identifier."""

        if (
            not isinstance(certificate_id, str)
            or not certificate_id.strip()
        ):
            raise CertificateStorageError(
                "Invalid certificate identifier."
            )

        try:

            return self.store.get_certificate(
                certificate_id,
                namespace=CERTIFICATE_NAMESPACE
            )

        except SecureStoreNotFoundError as exc:

            raise CertificateStorageError(
                "Certificate was not found."
            ) from exc

        except SecureStoreError as exc:

            raise CertificateStorageError(
                "Unable to retrieve certificate."
            ) from exc

    # ============================================================
    # ISSUED CERTIFICATE LISTING
    # ============================================================

    def list_issued_certificates(self) -> List[Dict]:
        """List stored certificate metadata, excluding the root CA."""

        results = []

        try:

            certificate_ids = self.store.list_keys(
                namespace=CERTIFICATE_METADATA_NAMESPACE
            )

            for certificate_id in certificate_ids:

                try:

                    metadata = self.store.get_record(
                        certificate_id,
                        namespace=CERTIFICATE_METADATA_NAMESPACE
                    )

                    results.append(metadata)

                except SecureStoreNotFoundError:
                    continue

            return results

        except SecureStoreError as exc:

            raise CertificateStorageError(
                "Unable to list issued certificates."
            ) from exc

    # ============================================================
    # CERTIFICATE AUTHORITY STATUS
    # ============================================================

    def get_status(self) -> Dict:
        """Return non-sensitive CA status information."""

        certificate = self._root_certificate

        return {
            "status": "operational",
            "ca_name": self.config.ca_name,
            "organization": self.config.organization,
            "signature_algorithm": "ECDSA-SECP256R1-SHA256",
            "certificate_format": "X.509",
            "root_fingerprint_sha256": (
                self.get_root_fingerprint()
            ),
            "root_not_after": (
                self._certificate_not_after(
                    certificate
                ).isoformat()
            ),
            "issued_certificates": len(
                self.list_issued_certificates()
            )
        }
