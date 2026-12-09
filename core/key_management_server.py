
"""
====================================================================
SAR-Sec FANET
Key Management Server (KMS)
====================================================================

Research:
An Efficient Security Protocol for Search and Rescue
Flying Ad Hoc Networks Applications.

Purpose:
    Centralized management of cryptographic keys used by
    authorized SAR-Sec FANET entities.

Responsibilities:
    - Generate cryptographically secure session keys
    - Register and maintain key metadata
    - Securely store key material
    - Retrieve active keys for authorized protocol operations
    - Rotate session keys
    - Revoke compromised or expired keys
    - Enforce key expiration
    - Maintain key lifecycle statistics

Cryptographic design:
    Session key generation: secrets.token_bytes()
    Session key size:       256 bits
    Key storage:            SecureStore
    Key storage encryption: AES-256-GCM (SecureStore module)

IMPORTANT:
    This module manages key lifecycle and storage.
    It does not implement ECDH, ECDSA, HKDF or AES-GCM
    communication operations. Those belong in crypto_utils.py
    and the session establishment modules.

====================================================================
"""

import logging
import secrets
import threading
import time
import uuid

from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Optional

from core.secure_store import (
    SecureStore,
    SecureStoreError,
    SecureStoreNotFoundError
)


logger = logging.getLogger(__name__)


# ================================================================
# CONSTANTS
# ================================================================

DEFAULT_KEY_SIZE = 32

DEFAULT_KEY_LIFETIME = 3600

KEY_NAMESPACE = "keys"

KEY_METADATA_NAMESPACE = "key_metadata"


# ================================================================
# EXCEPTIONS
# ================================================================

class KeyManagementError(Exception):
    """Base exception for KMS operations."""


class KeyGenerationError(KeyManagementError):
    """Raised when key generation fails."""


class KeyNotFoundError(KeyManagementError):
    """Raised when a requested key does not exist."""


class KeyExpiredError(KeyManagementError):
    """Raised when a key has expired."""


class KeyRevokedError(KeyManagementError):
    """Raised when a key has been revoked."""


class KeyValidationError(KeyManagementError):
    """Raised when key metadata or input is invalid."""


class KeyStorageError(KeyManagementError):
    """Raised when key storage operations fail."""


# ================================================================
# KEY STATUS
# ================================================================

class KeyStatus(Enum):
    """Supported key lifecycle states."""

    ACTIVE = "active"

    EXPIRED = "expired"

    REVOKED = "revoked"

    SUPERSEDED = "superseded"


# ================================================================
# KEY TYPE
# ================================================================

class KeyType(Enum):
    """Supported key categories."""

    SESSION = "session"

    ECDH_SHARED = "ecdh_shared"

    SYMMETRIC = "symmetric"


# ================================================================
# KEY METADATA
# ================================================================

@dataclass
class KeyMetadata:
    """
    Describes a managed cryptographic key.

    The actual key material is stored separately in SecureStore.
    """

    key_id: str

    owner_id: str

    key_type: str

    algorithm: str

    key_size: int

    created_at: float

    expires_at: float

    status: str

    version: int = 1

    session_id: Optional[str] = None

    previous_key_id: Optional[str] = None

    revoked_at: Optional[float] = None

    revocation_reason: Optional[str] = None

    def to_dict(self) -> Dict:
        """Convert metadata into a serializable dictionary."""

        return {
            "key_id": self.key_id,
            "owner_id": self.owner_id,
            "key_type": self.key_type,
            "algorithm": self.algorithm,
            "key_size": self.key_size,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "status": self.status,
            "version": self.version,
            "session_id": self.session_id,
            "previous_key_id": self.previous_key_id,
            "revoked_at": self.revoked_at,
            "revocation_reason": self.revocation_reason
        }

    @classmethod
    def from_dict(cls, data: Dict) -> "KeyMetadata":
        """Reconstruct metadata from a dictionary."""

        return cls(
            key_id=data["key_id"],
            owner_id=data["owner_id"],
            key_type=data["key_type"],
            algorithm=data["algorithm"],
            key_size=data["key_size"],
            created_at=data["created_at"],
            expires_at=data["expires_at"],
            status=data["status"],
            version=data.get("version", 1),
            session_id=data.get("session_id"),
            previous_key_id=data.get("previous_key_id"),
            revoked_at=data.get("revoked_at"),
            revocation_reason=data.get("revocation_reason")
        )


# ================================================================
# KEY MANAGEMENT CONFIGURATION
# ================================================================

@dataclass(frozen=True)
class KeyManagementConfig:
    """KMS configuration parameters."""

    default_key_size: int = DEFAULT_KEY_SIZE

    default_key_lifetime: int = DEFAULT_KEY_LIFETIME

    maximum_key_lifetime: int = 86400

    minimum_key_lifetime: int = 60

    automatic_expiration: bool = True

    retain_revoked_metadata: bool = True

    def __post_init__(self):

        if self.default_key_size != 32:
            raise ValueError(
                "Session keys must be 32 bytes (AES-256)."
            )

        if self.minimum_key_lifetime <= 0:
            raise ValueError(
                "Minimum key lifetime must be positive."
            )

        if (
            self.default_key_lifetime
            < self.minimum_key_lifetime
        ):
            raise ValueError(
                "Default key lifetime is below minimum."
            )

        if (
            self.maximum_key_lifetime
            < self.default_key_lifetime
        ):
            raise ValueError(
                "Maximum lifetime is below default lifetime."
            )


# ================================================================
# KEY MANAGEMENT SERVER
# ================================================================

class KeyManagementServer:
    """
    Central SAR-Sec key management service.

    The KMS uses SecureStore for encrypted key persistence.

    Key material and key metadata are stored in separate
    namespaces to avoid exposing key material through metadata
    operations.
    """

    def __init__(
        self,
        secure_store: SecureStore,
        config: Optional[KeyManagementConfig] = None
    ):

        if not isinstance(secure_store, SecureStore):

            raise KeyValidationError(
                "A valid SecureStore instance is required."
            )

        self.store = secure_store

        self.config = config or KeyManagementConfig()

        self._lock = threading.RLock()

        self._statistics = {
            "keys_generated": 0,
            "keys_retrieved": 0,
            "keys_rotated": 0,
            "keys_revoked": 0,
            "keys_expired": 0,
            "failed_operations": 0
        }

        logger.info(
            "SAR-Sec Key Management Server initialized."
        )

    # ============================================================
    # VALIDATION
    # ============================================================

    @staticmethod
    def _validate_identifier(
        value: str,
        field_name: str
    ) -> None:
        """Validate entity and session identifiers."""

        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value) > 128
        ):

            raise KeyValidationError(
                f"Invalid {field_name}."
            )

    def _validate_lifetime(
        self,
        lifetime: Optional[int]
    ) -> int:
        """Validate requested key lifetime."""

        if lifetime is None:

            lifetime = self.config.default_key_lifetime

        if (
            isinstance(lifetime, bool)
            or not isinstance(lifetime, int)
        ):

            raise KeyValidationError(
                "Key lifetime must be an integer."
            )

        if (
            lifetime < self.config.minimum_key_lifetime
            or lifetime > self.config.maximum_key_lifetime
        ):

            raise KeyValidationError(
                "Requested key lifetime is outside permitted limits."
            )

        return lifetime

    # ============================================================
    # METADATA OPERATIONS
    # ============================================================

    def _save_metadata(
        self,
        metadata: KeyMetadata
    ) -> None:
        """Persist key metadata."""

        try:

            self.store.put_record(
                metadata.key_id,
                metadata.to_dict(),
                namespace=KEY_METADATA_NAMESPACE
            )

        except SecureStoreError as exc:

            raise KeyStorageError(
                "Unable to persist key metadata."
            ) from exc

    def _load_metadata(
        self,
        key_id: str
    ) -> KeyMetadata:
        """Retrieve key metadata."""

        self._validate_identifier(
            key_id,
            "key identifier"
        )

        try:

            data = self.store.get_record(
                key_id,
                namespace=KEY_METADATA_NAMESPACE
            )

            metadata = KeyMetadata.from_dict(data)

            if metadata.key_id != key_id:
                raise KeyValidationError(
                    "Key metadata identifier mismatch."
                )

            return metadata

        except SecureStoreNotFoundError as exc:

            raise KeyNotFoundError(
                f"Key {key_id} was not found."
            ) from exc

        except SecureStoreError as exc:

            raise KeyStorageError(
                "Unable to retrieve key metadata."
            ) from exc

    # ============================================================
    # KEY GENERATION
    # ============================================================

    def generate_key(
        self,
        owner_id: str,
        session_id: Optional[str] = None,
        lifetime: Optional[int] = None,
        key_type: KeyType = KeyType.SESSION
    ) -> KeyMetadata:
        """
        Generate and register a new symmetric session key.

        Key generation uses the operating system's cryptographic
        random number generator.

        The generated key is encrypted by SecureStore before
        being persisted.
        """

        self._validate_identifier(
            owner_id,
            "owner identifier"
        )

        if session_id is not None:

            self._validate_identifier(
                session_id,
                "session identifier"
            )

        if not isinstance(key_type, KeyType):

            raise KeyValidationError(
                "Unsupported key type."
            )

        lifetime = self._validate_lifetime(
            lifetime
        )

        try:

            key_material = secrets.token_bytes(
                self.config.default_key_size
            )

            key_id = str(uuid.uuid4())

            current_time = time.time()

            metadata = KeyMetadata(
                key_id=key_id,
                owner_id=owner_id,
                key_type=key_type.value,
                algorithm="AES-256-GCM",
                key_size=self.config.default_key_size * 8,
                created_at=current_time,
                expires_at=current_time + lifetime,
                status=KeyStatus.ACTIVE.value,
                session_id=session_id
            )

            with self._lock:

                # Store key material separately from metadata.
                self.store.put_secret(
                    key_id,
                    key_material,
                    namespace=KEY_NAMESPACE
                )

                try:

                    self._save_metadata(metadata)

                except Exception:

                    # Avoid leaving unreferenced key material.
                    self.store.delete(
                        key_id,
                        namespace=KEY_NAMESPACE
                    )

                    raise

                self._statistics["keys_generated"] += 1

            logger.info(
                "New key generated for owner %s.",
                owner_id
            )

            return metadata

        except SecureStoreError as exc:

            self._statistics["failed_operations"] += 1

            raise KeyGenerationError(
                "Key generation or storage failed."
            ) from exc

    # ============================================================
    # KEY RETRIEVAL
    # ============================================================

    def get_key(
        self,
        key_id: str,
        requesting_entity: str
    ) -> bytes:
        """
        Retrieve an active key.

        The requesting entity must match the key owner.

        This is a basic ownership check, not a complete
        authentication or authorization mechanism. The calling
        protocol component must authenticate the requester first.
        """

        self._validate_identifier(
            requesting_entity,
            "requesting entity"
        )

        with self._lock:

            metadata = self._load_metadata(key_id)

            if metadata.owner_id != requesting_entity:

                self._statistics["failed_operations"] += 1

                raise KeyValidationError(
                    "Entity is not authorized to retrieve this key."
                )

            if metadata.status == KeyStatus.REVOKED.value:

                raise KeyRevokedError(
                    "The requested key has been revoked."
                )

            if metadata.status == KeyStatus.SUPERSEDED.value:

                raise KeyManagementError(
                    "The requested key has been superseded."
                )

            if time.time() >= metadata.expires_at:

                self._expire_key(metadata)

                raise KeyExpiredError(
                    "The requested key has expired."
                )

            if metadata.status != KeyStatus.ACTIVE.value:

                raise KeyManagementError(
                    "The requested key is not active."
                )

            try:

                key_material = self.store.get_secret(
                    key_id,
                    namespace=KEY_NAMESPACE
                )

            except SecureStoreError as exc:

                raise KeyStorageError(
                    "Unable to retrieve key material."
                ) from exc

            if len(key_material) != self.config.default_key_size:

                raise KeyStorageError(
                    "Stored key has an invalid length."
                )

            self._statistics["keys_retrieved"] += 1

            return key_material

    # ============================================================
    # KEY EXPIRATION
    # ============================================================

    def _expire_key(
        self,
        metadata: KeyMetadata
    ) -> None:
        """Mark an expired key and remove its usable material."""

        metadata.status = KeyStatus.EXPIRED.value

        try:

            self.store.delete(
                metadata.key_id,
                namespace=KEY_NAMESPACE
            )

            self._save_metadata(metadata)

            self._statistics["keys_expired"] += 1

            logger.info(
                "Key %s expired.",
                metadata.key_id
            )

        except SecureStoreError as exc:

            raise KeyStorageError(
                "Unable to process expired key."
            ) from exc

    def expire_keys(self) -> int:
        """
        Find and expire all active keys whose validity has ended.

        Returns the number of keys expired.
        """

        if not self.config.automatic_expiration:
            return 0

        expired_count = 0

        with self._lock:

            key_ids = self.store.list_keys(
                namespace=KEY_METADATA_NAMESPACE
            )

            for key_id in key_ids:

                metadata = self._load_metadata(key_id)

                if (
                    metadata.status == KeyStatus.ACTIVE.value
                    and time.time() >= metadata.expires_at
                ):

                    self._expire_key(metadata)

                    expired_count += 1

        return expired_count

    # ============================================================
    # KEY ROTATION
    # ============================================================

    def rotate_key(
        self,
        old_key_id: str,
        requesting_entity: str,
        lifetime: Optional[int] = None
    ) -> KeyMetadata:
        """
        Replace an active key with a newly generated key.

        The old key is marked superseded and its usable key
        material is deleted.

        The new key receives a new identifier and version.
        """

        self._validate_identifier(
            requesting_entity,
            "requesting entity"
        )

        lifetime = self._validate_lifetime(
            lifetime
        )

        with self._lock:

            old_metadata = self._load_metadata(
                old_key_id
            )

            if old_metadata.owner_id != requesting_entity:

                raise KeyValidationError(
                    "Entity is not authorized to rotate this key."
                )

            if old_metadata.status == KeyStatus.REVOKED.value:

                raise KeyRevokedError(
                    "A revoked key cannot be rotated."
                )

            if old_metadata.status != KeyStatus.ACTIVE.value:

                raise KeyManagementError(
                    "Only active keys can be rotated."
                )

            if time.time() >= old_metadata.expires_at:

                self._expire_key(old_metadata)

                raise KeyExpiredError(
                    "Expired keys cannot be rotated."
                )

            # Create replacement key.
            new_metadata = self.generate_key(
                owner_id=old_metadata.owner_id,
                session_id=old_metadata.session_id,
                lifetime=lifetime,
                key_type=KeyType(old_metadata.key_type)
            )

            new_metadata.version = old_metadata.version + 1

            new_metadata.previous_key_id = old_metadata.key_id

            try:

                # Persist updated replacement metadata.
                self._save_metadata(new_metadata)

                # Retain old metadata for audit purposes.
                old_metadata.status = KeyStatus.SUPERSEDED.value

                self._save_metadata(old_metadata)

                # Remove old usable key material.
                self.store.delete(
                    old_key_id,
                    namespace=KEY_NAMESPACE
                )

            except SecureStoreError as exc:

                # Do not silently report a successful rotation.
                # The caller should treat the operation as failed
                # and investigate the resulting key states.
                raise KeyStorageError(
                    "Key rotation did not complete successfully."
                ) from exc

            self._statistics["keys_rotated"] += 1

            logger.info(
                "Key rotation completed for owner %s.",
                requesting_entity
            )

            return new_metadata

    # ============================================================
    # KEY REVOCATION
    # ============================================================

    def revoke_key(
        self,
        key_id: str,
        reason: str,
        requesting_entity: str
    ) -> bool:
        """
        Revoke a key and delete its usable key material.

        This implementation permits the key owner to revoke
        their own key. Administrative revocation by a KMS
        administrator should be added through a separate
        authenticated administrative interface.
        """

        self._validate_identifier(
            requesting_entity,
            "requesting entity"
        )

        if (
            not isinstance(reason, str)
            or not reason.strip()
            or len(reason) > 512
        ):

            raise KeyValidationError(
                "A valid revocation reason is required."
            )

        with self._lock:

            metadata = self._load_metadata(
                key_id
            )

            if metadata.owner_id != requesting_entity:

                raise KeyValidationError(
                    "Entity is not authorized to revoke this key."
                )

            if metadata.status == KeyStatus.REVOKED.value:
                return False

            metadata.status = KeyStatus.REVOKED.value

            metadata.revoked_at = time.time()

            metadata.revocation_reason = reason.strip()

            try:

                # Remove key material first.
                self.store.delete(
                    key_id,
                    namespace=KEY_NAMESPACE
                )

                # Preserve revocation metadata.
                if self.config.retain_revoked_metadata:

                    self._save_metadata(metadata)

                else:

                    self.store.delete(
                        key_id,
                        namespace=KEY_METADATA_NAMESPACE
                    )

            except SecureStoreError as exc:

                raise KeyStorageError(
                    "Key revocation could not be completed."
                ) from exc

            self._statistics["keys_revoked"] += 1

            logger.warning(
                "Key %s revoked.",
                key_id
            )

            return True

    # ============================================================
    # KEY METADATA RETRIEVAL
    # ============================================================

    def get_key_metadata(
        self,
        key_id: str
    ) -> Dict:
        """Return key metadata without exposing key material."""

        metadata = self._load_metadata(
            key_id
        )

        if (
            metadata.status == KeyStatus.ACTIVE.value
            and time.time() >= metadata.expires_at
        ):

            with self._lock:
                self._expire_key(metadata)

        return metadata.to_dict()

    # ============================================================
    # OWNER KEY LISTING
    # ============================================================

    def list_owner_keys(
        self,
        owner_id: str
    ) -> List[Dict]:
        """List metadata for keys belonging to an entity."""

        self._validate_identifier(
            owner_id,
            "owner identifier"
        )

        results = []

        with self._lock:

            key_ids = self.store.list_keys(
                namespace=KEY_METADATA_NAMESPACE
            )

            for key_id in key_ids:

                metadata = self._load_metadata(key_id)

                if metadata.owner_id != owner_id:
                    continue

                if (
                    metadata.status == KeyStatus.ACTIVE.value
                    and time.time() >= metadata.expires_at
                ):

                    self._expire_key(metadata)

                results.append(
                    metadata.to_dict()
                )

        return results

    # ============================================================
    # SESSION KEY MANAGEMENT
    # ============================================================

    def generate_session_key(
        self,
        owner_id: str,
        session_id: str,
        lifetime: Optional[int] = None
    ) -> KeyMetadata:
        """Generate a 256-bit key associated with a session."""

        return self.generate_key(
            owner_id=owner_id,
            session_id=session_id,
            lifetime=lifetime,
            key_type=KeyType.SESSION
        )

    def get_session_key(
        self,
        key_id: str,
        owner_id: str
    ) -> bytes:
        """Retrieve an active session key."""

        return self.get_key(
            key_id=key_id,
            requesting_entity=owner_id
        )

    # ============================================================
    # STATISTICS
    # ============================================================

    def get_statistics(self) -> Dict:
        """Return KMS operational statistics."""

        with self._lock:

            return {
                **self._statistics,
                "tracked_keys": len(
                    self.store.list_keys(
                        namespace=KEY_METADATA_NAMESPACE
                    )
                )
            }

    # ============================================================
    # HEALTH CHECK
    # ============================================================

    def health_check(self) -> Dict:
        """Return basic KMS health information."""

        try:

            storage_statistics = self.store.get_statistics()

            return {
                "status": "operational",
                "storage_available": True,
                "tracked_keys": storage_statistics[
                    "total_records"
                ],
                "encryption": "AES-256-GCM"
            }

        except SecureStoreError:

            return {
                "status": "degraded",
                "storage_available": False,
                "tracked_keys": 0,
                "encryption": "AES-256-GCM"
            }
