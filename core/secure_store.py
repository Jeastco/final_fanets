
"""
====================================================================
SAR-Sec FANET
Core Secure Storage Module
====================================================================

Purpose:
    Securely persist sensitive SAR-Sec protocol records.

Storage:
    SQLite database

Encryption:
    AES-256-GCM
    256-bit encryption key
    96-bit random nonce
    128-bit authentication tag

Security features:
    - Authenticated encryption
    - Unique random nonce per encryption operation
    - Authenticated additional data (AAD)
    - Parameterized SQL statements
    - File permission restrictions
    - Encrypted records at rest
    - Thread-safe database access
    - Explicit key management
    - Integrity verification during retrieval

IMPORTANT:
    The encryption key must be supplied by the application.
    This module does not generate or persist the master key.

    Never store the master encryption key in the same database
    that it protects.

====================================================================
"""

import base64
import json
import logging
import os
import secrets
import sqlite3
import threading
import time

from pathlib import Path
from typing import Any, Dict, List, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


logger = logging.getLogger(__name__)


# ================================================================
# CONSTANTS
# ================================================================

KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16

SCHEMA_VERSION = 1

DEFAULT_NAMESPACE = "general"


# ================================================================
# EXCEPTIONS
# ================================================================

class SecureStoreError(Exception):
    """Base exception for secure storage operations."""


class SecureStoreConfigurationError(SecureStoreError):
    """Invalid secure storage configuration."""


class SecureStoreIntegrityError(SecureStoreError):
    """Encrypted data failed authentication or integrity checks."""


class SecureStoreNotFoundError(SecureStoreError):
    """Requested record does not exist."""


class SecureStoreSerializationError(SecureStoreError):
    """Record serialization or deserialization failed."""


# ================================================================
# SECURE STORE
# ================================================================

class SecureStore:
    """
    Encrypted SQLite-backed key-value storage.

    Each record is encrypted independently using AES-256-GCM.

    Database fields:
        namespace
        record_key
        nonce
        ciphertext
        created_at
        updated_at

    The namespace and record key are used as authenticated
    additional data (AAD), preventing ciphertext from being
    silently moved between records.
    """

    def __init__(
        self,
        database_path: str,
        encryption_key: bytes
    ):

        self.database_path = Path(database_path).expanduser()

        self._validate_encryption_key(encryption_key)

        self._aes = AESGCM(encryption_key)

        self._lock = threading.RLock()

        self._closed = False

        # Create the database directory.
        self.database_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        # Restrict directory permissions on POSIX systems.
        if os.name == "posix":

            os.chmod(
                self.database_path.parent,
                0o700
            )

        self._connection = sqlite3.connect(
            str(self.database_path),
            check_same_thread=False,
            timeout=30
        )

        self._connection.row_factory = sqlite3.Row

        self._configure_database()

        self._initialize_database()

        # Restrict database file permissions.
        if os.name == "posix":

            os.chmod(
                self.database_path,
                0o600
            )

        logger.info(
            "Secure storage initialized."
        )

    # ============================================================
    # KEY VALIDATION
    # ============================================================

    @staticmethod
    def _validate_encryption_key(
        encryption_key: bytes
    ) -> None:
        """
        Validate AES-256 encryption key.

        A 32-byte key is required.
        """

        if not isinstance(encryption_key, bytes):

            raise SecureStoreConfigurationError(
                "Encryption key must be bytes."
            )

        if len(encryption_key) != KEY_SIZE:

            raise SecureStoreConfigurationError(
                "AES-256 requires an exactly 32-byte key."
            )

    # ============================================================
    # DATABASE CONFIGURATION
    # ============================================================

    def _configure_database(self) -> None:
        """Configure SQLite security and reliability settings."""

        self._ensure_open()

        with self._lock:

            self._connection.execute(
                "PRAGMA foreign_keys = ON"
            )

            self._connection.execute(
                "PRAGMA secure_delete = ON"
            )

            self._connection.execute(
                "PRAGMA journal_mode = WAL"
            )

            self._connection.execute(
                "PRAGMA synchronous = FULL"
            )

            self._connection.execute(
                "PRAGMA busy_timeout = 30000"
            )

            self._connection.commit()

    # ============================================================
    # DATABASE INITIALIZATION
    # ============================================================

    def _initialize_database(self) -> None:
        """Create the encrypted records table."""

        self._ensure_open()

        with self._lock:

            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS secure_records (

                    namespace TEXT NOT NULL,

                    record_key TEXT NOT NULL,

                    nonce BLOB NOT NULL,

                    ciphertext BLOB NOT NULL,

                    created_at REAL NOT NULL,

                    updated_at REAL NOT NULL,

                    PRIMARY KEY (
                        namespace,
                        record_key
                    )

                )
                """
            )

            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS store_metadata (

                    metadata_key TEXT PRIMARY KEY,

                    metadata_value TEXT NOT NULL

                )
                """
            )

            self._connection.execute(
                """
                INSERT OR IGNORE INTO store_metadata
                (metadata_key, metadata_value)
                VALUES (?, ?)
                """,
                (
                    "schema_version",
                    str(SCHEMA_VERSION)
                )
            )

            row = self._connection.execute(
                """
                SELECT metadata_value
                FROM store_metadata
                WHERE metadata_key = ?
                """,
                ("schema_version",)
            ).fetchone()

            if (
                row is None
                or int(row["metadata_value"]) != SCHEMA_VERSION
            ):

                raise SecureStoreConfigurationError(
                    "Unsupported secure store schema version."
                )

            self._connection.commit()

    # ============================================================
    # STATE VALIDATION
    # ============================================================

    def _ensure_open(self) -> None:
        """Prevent operations after the database is closed."""

        if self._closed:

            raise SecureStoreError(
                "Secure store is closed."
            )

    @staticmethod
    def _validate_identifier(
        value: str,
        field_name: str
    ) -> None:
        """Validate namespace and record identifiers."""

        if not isinstance(value, str):

            raise ValueError(
                f"{field_name} must be a string."
            )

        if not value or not value.strip():

            raise ValueError(
                f"{field_name} cannot be empty."
            )

        if len(value) > 256:

            raise ValueError(
                f"{field_name} exceeds 256 characters."
            )

    # ============================================================
    # ADDITIONAL AUTHENTICATED DATA
    # ============================================================

    @staticmethod
    def _build_aad(
        namespace: str,
        record_key: str
    ) -> bytes:
        """
        Construct authenticated additional data.

        Binding ciphertext to its namespace and record key
        prevents cross-record substitution.
        """

        return (
            f"SAR-SEC-STORE|{SCHEMA_VERSION}|"
            f"{namespace}|{record_key}"
        ).encode("utf-8")

    # ============================================================
    # ENCRYPTION
    # ============================================================

    def _encrypt(
        self,
        plaintext: bytes,
        namespace: str,
        record_key: str
    ):
        """Encrypt a record using AES-256-GCM."""

        if not isinstance(plaintext, bytes):

            raise TypeError(
                "Plaintext must be bytes."
            )

        nonce = secrets.token_bytes(
            NONCE_SIZE
        )

        aad = self._build_aad(
            namespace,
            record_key
        )

        ciphertext = self._aes.encrypt(
            nonce,
            plaintext,
            aad
        )

        return nonce, ciphertext

    # ============================================================
    # DECRYPTION
    # ============================================================

    def _decrypt(
        self,
        nonce: bytes,
        ciphertext: bytes,
        namespace: str,
        record_key: str
    ) -> bytes:
        """Decrypt and authenticate a stored record."""

        if len(nonce) != NONCE_SIZE:

            raise SecureStoreIntegrityError(
                "Stored nonce has an invalid length."
            )

        if len(ciphertext) < TAG_SIZE:

            raise SecureStoreIntegrityError(
                "Stored ciphertext is too short."
            )

        aad = self._build_aad(
            namespace,
            record_key
        )

        try:

            return self._aes.decrypt(
                nonce,
                ciphertext,
                aad
            )

        except InvalidTag as exc:

            logger.error(
                "Secure record authentication failed."
            )

            raise SecureStoreIntegrityError(
                "Record authentication failed. "
                "The key or encrypted data may be incorrect."
            ) from exc

    # ============================================================
    # LOW-LEVEL STORAGE
    # ============================================================

    def _write_encrypted(
        self,
        namespace: str,
        record_key: str,
        plaintext: bytes
    ) -> None:
        """Encrypt and store a record atomically."""

        self._ensure_open()

        self._validate_identifier(
            namespace,
            "Namespace"
        )

        self._validate_identifier(
            record_key,
            "Record key"
        )

        nonce, ciphertext = self._encrypt(
            plaintext,
            namespace,
            record_key
        )

        timestamp = time.time()

        with self._lock:

            try:

                self._connection.execute(
                    """
                    INSERT INTO secure_records (

                        namespace,
                        record_key,
                        nonce,
                        ciphertext,
                        created_at,
                        updated_at

                    )
                    VALUES (?, ?, ?, ?, ?, ?)

                    ON CONFLICT(namespace, record_key)
                    DO UPDATE SET

                        nonce = excluded.nonce,

                        ciphertext = excluded.ciphertext,

                        updated_at = excluded.updated_at
                    """,
                    (
                        namespace,
                        record_key,
                        nonce,
                        ciphertext,
                        timestamp,
                        timestamp
                    )
                )

                self._connection.commit()

            except sqlite3.Error as exc:

                self._connection.rollback()

                logger.error(
                    "Secure record write failed."
                )

                raise SecureStoreError(
                    "Unable to write secure record."
                ) from exc

    def _read_encrypted(
        self,
        namespace: str,
        record_key: str
    ) -> bytes:
        """Retrieve and decrypt a record."""

        self._ensure_open()

        self._validate_identifier(
            namespace,
            "Namespace"
        )

        self._validate_identifier(
            record_key,
            "Record key"
        )

        with self._lock:

            try:

                row = self._connection.execute(
                    """
                    SELECT nonce, ciphertext
                    FROM secure_records
                    WHERE namespace = ?
                    AND record_key = ?
                    """,
                    (
                        namespace,
                        record_key
                    )
                ).fetchone()

            except sqlite3.Error as exc:

                raise SecureStoreError(
                    "Unable to retrieve secure record."
                ) from exc

        if row is None:

            raise SecureStoreNotFoundError(
                "Requested secure record was not found."
            )

        return self._decrypt(
            bytes(row["nonce"]),
            bytes(row["ciphertext"]),
            namespace,
            record_key
        )

    # ============================================================
    # SECRET STORAGE
    # ============================================================

    def put_secret(
        self,
        record_key: str,
        secret: bytes,
        namespace: str = DEFAULT_NAMESPACE
    ) -> None:
        """
        Store sensitive binary data.

        Suitable for:
            - Encrypted private-key material
            - Session secrets
            - Protected credentials
            - Other binary security records

        The caller remains responsible for secure key lifecycle
        and for controlling access to the encryption key.
        """

        if not isinstance(secret, bytes):

            raise TypeError(
                "Secret must be supplied as bytes."
            )

        self._write_encrypted(
            namespace,
            record_key,
            secret
        )

    def get_secret(
        self,
        record_key: str,
        namespace: str = DEFAULT_NAMESPACE
    ) -> bytes:
        """Retrieve a decrypted binary secret."""

        return self._read_encrypted(
            namespace,
            record_key
        )

    # ============================================================
    # STRUCTURED RECORD STORAGE
    # ============================================================

    def put_record(
        self,
        record_key: str,
        record: Dict[str, Any],
        namespace: str = DEFAULT_NAMESPACE
    ) -> None:
        """
        Store a JSON-serializable dictionary.

        Suitable for:
            - Certificate metadata
            - UAV registration records
            - Ticket records
            - Session metadata
            - Revocation records
        """

        if not isinstance(record, dict):

            raise SecureStoreSerializationError(
                "Structured records must be dictionaries."
            )

        try:

            plaintext = json.dumps(
                record,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False
            ).encode("utf-8")

        except (
            TypeError,
            ValueError
        ) as exc:

            raise SecureStoreSerializationError(
                "Record is not JSON serializable."
            ) from exc

        self._write_encrypted(
            namespace,
            record_key,
            plaintext
        )

    def get_record(
        self,
        record_key: str,
        namespace: str = DEFAULT_NAMESPACE
    ) -> Dict[str, Any]:
        """Retrieve a decrypted structured record."""

        plaintext = self._read_encrypted(
            namespace,
            record_key
        )

        try:

            record = json.loads(
                plaintext.decode("utf-8")
            )

        except (
            UnicodeDecodeError,
            json.JSONDecodeError
        ) as exc:

            raise SecureStoreSerializationError(
                "Stored record could not be decoded."
            ) from exc

        if not isinstance(record, dict):

            raise SecureStoreSerializationError(
                "Stored structured record is not a dictionary."
            )

        return record

    # ============================================================
    # CERTIFICATE STORAGE
    # ============================================================

    def store_certificate(
        self,
        certificate_id: str,
        certificate_pem: bytes,
        namespace: str = "certificates"
    ) -> None:
        """Store a certificate in encrypted form."""

        if not isinstance(certificate_pem, bytes):

            raise TypeError(
                "Certificate must be PEM bytes."
            )

        self.put_secret(
            certificate_id,
            certificate_pem,
            namespace
        )

    def get_certificate(
        self,
        certificate_id: str,
        namespace: str = "certificates"
    ) -> bytes:
        """Retrieve a stored certificate."""

        return self.get_secret(
            certificate_id,
            namespace
        )

    # ============================================================
    # TICKET STORAGE
    # ============================================================

    def store_ticket(
        self,
        ticket_id: str,
        ticket_data: Dict[str, Any]
    ) -> None:
        """Store a protocol ticket."""

        self.put_record(
            ticket_id,
            ticket_data,
            namespace="tickets"
        )

    def get_ticket(
        self,
        ticket_id: str
    ) -> Dict[str, Any]:
        """Retrieve a protocol ticket."""

        return self.get_record(
            ticket_id,
            namespace="tickets"
        )

    # ============================================================
    # SESSION STORAGE
    # ============================================================

    def store_session(
        self,
        session_id: str,
        session_data: Dict[str, Any]
    ) -> None:
        """Store session metadata."""

        self.put_record(
            session_id,
            session_data,
            namespace="sessions"
        )

    def get_session(
        self,
        session_id: str
    ) -> Dict[str, Any]:
        """Retrieve session metadata."""

        return self.get_record(
            session_id,
            namespace="sessions"
        )

    # ============================================================
    # RECORD MANAGEMENT
    # ============================================================

    def exists(
        self,
        record_key: str,
        namespace: str = DEFAULT_NAMESPACE
    ) -> bool:
        """Check whether a record exists."""

        self._ensure_open()

        with self._lock:

            row = self._connection.execute(
                """
                SELECT 1
                FROM secure_records
                WHERE namespace = ?
                AND record_key = ?
                """,
                (
                    namespace,
                    record_key
                )
            ).fetchone()

            return row is not None

    def delete(
        self,
        record_key: str,
        namespace: str = DEFAULT_NAMESPACE
    ) -> bool:
        """Delete a stored record."""

        self._ensure_open()

        self._validate_identifier(
            namespace,
            "Namespace"
        )

        self._validate_identifier(
            record_key,
            "Record key"
        )

        with self._lock:

            cursor = self._connection.execute(
                """
                DELETE FROM secure_records
                WHERE namespace = ?
                AND record_key = ?
                """,
                (
                    namespace,
                    record_key
                )
            )

            self._connection.commit()

            return cursor.rowcount > 0

    def list_keys(
        self,
        namespace: str = DEFAULT_NAMESPACE
    ) -> List[str]:
        """
        List record identifiers in a namespace.

        Only identifiers are returned. Decrypted values are
        never exposed through this operation.
        """

        self._ensure_open()

        self._validate_identifier(
            namespace,
            "Namespace"
        )

        with self._lock:

            rows = self._connection.execute(
                """
                SELECT record_key
                FROM secure_records
                WHERE namespace = ?
                ORDER BY record_key
                """,
                (namespace,)
            ).fetchall()

            return [
                row["record_key"]
                for row in rows
            ]

    def delete_namespace(
        self,
        namespace: str
    ) -> int:
        """Delete every record belonging to a namespace."""

        self._ensure_open()

        self._validate_identifier(
            namespace,
            "Namespace"
        )

        with self._lock:

            cursor = self._connection.execute(
                """
                DELETE FROM secure_records
                WHERE namespace = ?
                """,
                (namespace,)
            )

            self._connection.commit()

            return cursor.rowcount

    # ============================================================
    # STORAGE STATISTICS
    # ============================================================

    def get_statistics(self) -> Dict[str, Any]:
        """Return non-sensitive storage statistics."""

        self._ensure_open()

        with self._lock:

            total = self._connection.execute(
                """
                SELECT COUNT(*) AS total
                FROM secure_records
                """
            ).fetchone()["total"]

            namespaces = self._connection.execute(
                """
                SELECT COUNT(DISTINCT namespace) AS total
                FROM secure_records
                """
            ).fetchone()["total"]

            database_size = (
                self.database_path.stat().st_size
                if self.database_path.exists()
                else 0
            )

            return {
                "total_records": total,
                "total_namespaces": namespaces,
                "database_size_bytes": database_size,
                "encryption": "AES-256-GCM",
                "schema_version": SCHEMA_VERSION
            }

    # ============================================================
    # DATABASE MAINTENANCE
    # ============================================================

    def checkpoint(self) -> None:
        """
        Checkpoint the SQLite WAL.

        This is an operational maintenance function.
        It does not guarantee forensic removal of previous data.
        """

        self._ensure_open()

        with self._lock:

            self._connection.execute(
                "PRAGMA wal_checkpoint(TRUNCATE)"
            )

    # ============================================================
    # CLOSE
    # ============================================================

    def close(self) -> None:
        """Close the database connection safely."""

        with self._lock:

            if self._closed:
                return

            self._connection.close()

            self._closed = True

            logger.info(
                "Secure storage connection closed."
            )

    # ============================================================
    # CONTEXT MANAGER
    # ============================================================

    def __enter__(self):
        self._ensure_open()
        return self

    def __exit__(
        self,
        exc_type,
        exc_value,
        traceback
    ):

        self.close()

        return False


# ================================================================
# KEY GENERATION UTILITY
# ================================================================

def generate_store_key() -> bytes:
    """
    Generate a cryptographically secure 256-bit storage key.

    IMPORTANT:
        Generate this key once during secure provisioning.
        Store it outside the database, preferably in a dedicated
        key-management system or protected operating-system secret
        store.

        Do not generate a new key every time the application starts.
    """

    return secrets.token_bytes(KEY_SIZE)


# ================================================================
# ENVIRONMENT KEY LOADER
# ================================================================

def load_store_key_from_environment(
    variable_name: str = "SAR_SEC_STORE_KEY"
) -> bytes:
    """
    Load a Base64-encoded 32-byte key from an environment variable.

    This is a development integration option. Environment
    variables can be exposed through process inspection, crash
    diagnostics, or misconfigured services. Prefer a dedicated
    secret manager for production.
    """

    encoded_key = os.environ.get(
        variable_name
    )

    if not encoded_key:

        raise SecureStoreConfigurationError(
            f"Environment variable {variable_name} is not set."
        )

    try:

        key = base64.b64decode(
            encoded_key,
            validate=True
        )

    except Exception as exc:

        raise SecureStoreConfigurationError(
            "Storage key is not valid Base64."
        ) from exc

    SecureStore._validate_encryption_key(
        key
    )

    return key
