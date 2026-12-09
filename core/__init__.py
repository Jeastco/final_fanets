
"""
====================================================================
SAR-Sec FANET - Core Package
====================================================================

Central package for foundational SAR-Sec components.

Modules:
    crypto_utils
    messages
    certificate_authority
    key_management_server
    ground_control_station
    uav_node
    replay_protection
    rate_limiter
    secure_store

====================================================================
"""

from core.crypto_utils import CryptoUtils

from core.messages import (
    ProtocolMessage,
    MessageType,
    MessageStatus,
    MessageFactory,
    MessageError,
    MessageValidationError,
    MessageSerializationError
)

from core.certificate_authority import (
    CertificateAuthority,
    CertificateAuthorityConfig,
    CertificateValidationError
)

from core.key_management_server import (
    KeyManagementServer,
    KeyManagementConfig,
    KeyMetadata,
    KeyStatus,
    KeyType
)

from core.ground_control_station import (
    GroundControlStation,
    GCSConfig,
    GCSSession,
    RegisteredUAV,
    GCSError,
    GCSAuthenticationError,
    GCSTicketError,
    GCSSessionError
)

from core.uav_node import (
    UAVNode,
    UAVState
)

from core.replay_protection import (
    ReplayProtection,
    ReplayProtectionConfig,
    ReplayProtectionError
)

from core.rate_limiter import (
    RateLimiter,
    RateLimitConfig
)

from core.secure_store import (
    SecureStore,
    SecureStoreError,
    generate_store_key,
    load_store_key_from_environment
)


__version__ = "1.0.0"

__author__ = "SAR-Sec FANET Research Project"


__all__ = [
    # Cryptography
    "CryptoUtils",

    # Messages
    "ProtocolMessage",
    "MessageType",
    "MessageStatus",
    "MessageFactory",
    "MessageError",
    "MessageValidationError",
    "MessageSerializationError",

    # Certificate Authority
    "CertificateAuthority",
    "CertificateAuthorityConfig",
    "CertificateValidationError",

    # Key Management
    "KeyManagementServer",
    "KeyManagementConfig",
    "KeyMetadata",
    "KeyStatus",
    "KeyType",

    # Ground Control Station
    "GroundControlStation",
    "GCSConfig",
    "GCSSession",
    "RegisteredUAV",
    "GCSError",
    "GCSAuthenticationError",
    "GCSTicketError",
    "GCSSessionError",

    # UAV
    "UAVNode",
    "UAVState",

    # Replay Protection
    "ReplayProtection",
    "ReplayProtectionConfig",
    "ReplayProtectionError",

    # Rate Limiting
    "RateLimiter",
    "RateLimitConfig",

    # Secure Storage
    "SecureStore",
    "SecureStoreError",
    "generate_store_key",
    "load_store_key_from_environment"
]
