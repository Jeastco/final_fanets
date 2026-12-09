
"""
SAR-Sec FANET
Phase 1: UAV Registration Package

Exports registration models, request generation,
authentication and Authentication Server components.
"""

from protocol.phase1_registration.models import (
    RegistrationMessageType,
    RegistrationStatus,
    RegistrationModelError,
    RegistrationValidationError,
    RegistrationSerializationError,
    UAVRegistration,
    RegistrationRequest,
    RegistrationResponse,
)

from protocol.phase1_registration.register_request import (
    RegistrationRequestBuilder,
    RegistrationRequestError,
    RegistrationKeyError,
    RegistrationSigningError,
)

from protocol.phase1_registration.authentication import (
    RegistrationAuthenticator,
    AuthenticationResult,
    AuthenticationError,
    InvalidRegistrationRequest,
    SignatureVerificationError,
    ReplayDetectedError,
    AuthenticationConfigurationError,
)

from protocol.phase1_registration.auth_server import (
    AuthenticationServer,
    AuthenticationServerConfig,
    AuthenticationServerError,
    CertificateValidationError,
    IdentityMismatchError,
    RegistrationRejectedError,
)


__all__ = [
    # Models
    "RegistrationMessageType",
    "RegistrationStatus",
    "RegistrationModelError",
    "RegistrationValidationError",
    "RegistrationSerializationError",
    "UAVRegistration",
    "RegistrationRequest",
    "RegistrationResponse",

    # Request generation
    "RegistrationRequestBuilder",
    "RegistrationRequestError",
    "RegistrationKeyError",
    "RegistrationSigningError",

    # Authentication
    "RegistrationAuthenticator",
    "AuthenticationResult",
    "AuthenticationError",
    "InvalidRegistrationRequest",
    "SignatureVerificationError",
    "ReplayDetectedError",
    "AuthenticationConfigurationError",

    # Authentication Server
    "AuthenticationServer",
    "AuthenticationServerConfig",
    "AuthenticationServerError",
    "CertificateValidationError",
    "IdentityMismatchError",
    "RegistrationRejectedError",
]
