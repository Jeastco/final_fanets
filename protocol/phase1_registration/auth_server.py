"""
SAR-Sec Phase 1 - Authentication Server
=======================================

Authenticates UAV registration requests.

Responsibilities:
- Validate registration request structure
- Apply sliding-window DoS rate limiting
- Verify registration authentication
- Validate CA-issued identity certificates
- Verify UAV identity and public-key matching
- Reject duplicate registrations
- Maintain authentication records and statistics

The Authentication Server does not:
- Generate UAV private keys
- Issue session tickets
- Generate peer session keys
- Bypass authentication by directly approving UAVs
"""

from __future__ import annotations

import base64
import json
import threading
import time

from typing import Any, Dict, Optional

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from core.certificate_authority import (
    CertificateAuthority,
    CertificateValidationError as CACertificateValidationError,
)

# --- IMPORTANT: Adjust this import to match your actual rate_limiter module ---
try:
    from core.rate_limiter import RateLimiter
except ImportError:
    from core.rate_limiter import SlidingWindowRateLimiter as RateLimiter

from protocol.phase1_registration.authentication import (
    RegistrationAuthenticator,
    AuthenticationResult,
)

from protocol.phase1_registration.models import (
    RegistrationRequest,
    RegistrationResponse,
    RegistrationStatus,
    RegistrationMessageType,
)


# ============================================================
# EXCEPTIONS
# ============================================================

class AuthenticationServerError(Exception):
    """Base exception for authentication-server operations."""


class CertificateValidationError(AuthenticationServerError):
    """Raised when certificate validation fails."""


class IdentityMismatchError(AuthenticationServerError):
    """Raised when UAV identity or public key does not match."""


class RegistrationRejectedError(AuthenticationServerError):
    """Raised when registration is rejected."""


# ============================================================
# CONFIGURATION
# ============================================================

class AuthenticationServerConfig:
    def __init__(
        self,
        server_id: str = "SAR-SEC-AS-001",
        certificate_validity_days: int = 365,
        max_timestamp_age: int = 120,
        max_future_skew: int = 30,
    ) -> None:

        if not isinstance(server_id, str) or not server_id.strip():
            raise ValueError("server_id must be a non-empty string.")

        if certificate_validity_days <= 0:
            raise ValueError("certificate_validity_days must be positive.")

        if max_timestamp_age <= 0:
            raise ValueError("max_timestamp_age must be positive.")

        if max_future_skew < 0:
            raise ValueError("max_future_skew cannot be negative.")

        self.server_id = server_id
        self.certificate_validity_days = certificate_validity_days
        self.max_timestamp_age = max_timestamp_age
        self.max_future_skew = max_future_skew


# ============================================================
# AUTHENTICATION SERVER
# ============================================================

class AuthenticationServer:
    """
    Central registration and authentication service.

    Registration sequence:

        UAV RegistrationRequest
                  |
                  v
          Sliding-window limiter
                  |
                  v
        RegistrationAuthenticator
                  |
                  v
          CA certificate validation
                  |
                  v
          Identity and key matching
                  |
                  v
          RegistrationResponse
    """

    def __init__(
        self,
        certificate_authority: CertificateAuthority,
        config: Optional[AuthenticationServerConfig] = None,
        authenticator: Optional[RegistrationAuthenticator] = None,
        rate_limiter: Optional[Any] = None,
    ) -> None:

        if not isinstance(certificate_authority, CertificateAuthority):
            raise AuthenticationServerError(
                "A valid CertificateAuthority is required."
            )

        self.ca = certificate_authority

        self.config = config if config is not None else AuthenticationServerConfig()

        self.authenticator = (
            authenticator
            if authenticator is not None
            else RegistrationAuthenticator(
                max_timestamp_age=self.config.max_timestamp_age,
                max_future_skew=self.config.max_future_skew,
            )
        )

        self.rate_limiter = rate_limiter if rate_limiter is not None else None

        self._registered_uavs: Dict[str, Dict[str, Any]] = {}

        self._approved_requests = 0
        self._rejected_requests = 0

        self._rejection_reasons: Dict[str, int] = {}

        self._lock = threading.RLock()

    # ========================================================
    # REGISTRATION
    # ========================================================

    def process_registration(
        self,
        request: RegistrationRequest | Dict[str, Any],
        certificate_data: bytes | str,
    ) -> RegistrationResponse:
        """
        Process one UAV registration request.

        A successful response is returned only after all
        authentication and certificate checks pass.
        """

        parsed_request = self._parse_request(request)

        identity_id = parsed_request.identity_id

        try:
            # ------------------------------------------------
            # 1. Rate limiting (if configured)
            # ------------------------------------------------
            if self.rate_limiter is not None:
                # Handle both RateLimiter (returns bool) and SlidingWindow (returns object)
                rate_result = self.rate_limiter.check_request(source_id=identity_id) if hasattr(self.rate_limiter, 'check_request') else self.rate_limiter.allow_request(identity_id)
                
                allowed = True
                if hasattr(rate_result, 'allowed'):
                    allowed = rate_result.allowed
                elif isinstance(rate_result, bool):
                    allowed = rate_result
                
                if not allowed:
                    raise RegistrationRejectedError("RATE_LIMITED")

            # ------------------------------------------------
            # 2. Duplicate registration check
            # ------------------------------------------------
            with self._lock:
                if identity_id in self._registered_uavs:
                    raise RegistrationRejectedError("ALREADY_REGISTERED")

            # ------------------------------------------------
            # 3. Authentication
            # ------------------------------------------------
            auth_result = self.authenticator.authenticate(parsed_request)

            if not self._authentication_succeeded(auth_result):
                raise RegistrationRejectedError("AUTHENTICATION_FAILED")

            # ------------------------------------------------
            # 4. Certificate and identity validation
            # ------------------------------------------------
            certificate = self._validate_certificate(
                identity_id=identity_id,
                signing_public_key=parsed_request.signing_public_key,
                certificate_data=certificate_data,
            )

            # ------------------------------------------------
            # 5. Record approved registration
            # ------------------------------------------------
            self._record_registration(
                request=parsed_request,
                certificate=certificate,
                auth_result=auth_result,
            )

            return self._create_approval_response(parsed_request, certificate)

        except Exception as exc:
            reason = self._normalise_rejection_reason(exc)

            with self._lock:
                self._rejected_requests += 1
                self._rejection_reasons[reason] = (
                    self._rejection_reasons.get(reason, 0) + 1
                )

            return self._create_rejection_response(parsed_request, reason)

    # ========================================================
    # AUTHENTICATION RESULT
    # ========================================================

    @staticmethod
    def _authentication_succeeded(result: AuthenticationResult) -> bool:
        if isinstance(result, bool):
            return result
        if hasattr(result, "authenticated"):
            return result.authenticated is True
        if hasattr(result, "success"):
            return result.success is True
        if hasattr(result, "is_authenticated"):
            return result.is_authenticated is True
        raise AuthenticationServerError(
            "AuthenticationResult does not expose a recognised success field."
        )

    # ========================================================
    # REQUEST PARSING
    # ========================================================

    @staticmethod
    def _parse_request(
        request: RegistrationRequest | Dict[str, Any],
    ) -> RegistrationRequest:

        if isinstance(request, RegistrationRequest):
            return request
        if isinstance(request, dict):
            return RegistrationRequest.from_dict(request)
        raise AuthenticationServerError("Unsupported registration request format.")

    # ========================================================
    # CERTIFICATE VALIDATION
    # ========================================================

    def _validate_certificate(
        self,
        identity_id: str,
        signing_public_key: str,
        certificate_data: bytes | str,
    ) -> x509.Certificate:
        """
        Validate the X.509 certificate and verify that the
        registration signing key matches its public key.
        """
        if isinstance(certificate_data, str):
            certificate_data = certificate_data.encode("utf-8")

        if not isinstance(certificate_data, bytes):
            raise CertificateValidationError("Certificate must be PEM bytes.")

        try:
            # 1. CA validates signature and identity
            self.ca.validate_certificate_or_raise(
                certificate_data=certificate_data,
                expected_identity=identity_id,
            )

            # 2. Load the certificate object
            certificate = self.ca.load_certificate(certificate_data)

            # 3. Extract the cert's public key
            cert_public_key = certificate.public_key()

            # 4. Decode the request's signing public key
            try:
                supplied_key_bytes = base64.b64decode(signing_public_key, validate=True)
                supplied_public_key = serialization.load_pem_public_key(supplied_key_bytes)
            except Exception as exc:
                raise IdentityMismatchError("Malformed signing public key.") from exc

            # 5. Compare keys in DER form
            cert_der = cert_public_key.public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            supplied_der = supplied_public_key.public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )

            if cert_der != supplied_der:
                raise IdentityMismatchError(
                    "Certificate public key does not match registration signing key."
                )

            return certificate

        except CACertificateValidationError as exc:
            raise CertificateValidationError(f"CA rejected certificate: {exc}") from exc
        except AuthenticationServerError:
            raise
        except Exception as exc:
            raise CertificateValidationError(f"Certificate validation failed: {exc}") from exc

    # ========================================================
    # REGISTRATION RECORD
    # ========================================================

    def _record_registration(
        self,
        request: RegistrationRequest,
        certificate: x509.Certificate,
        auth_result: AuthenticationResult,
    ) -> None:

        with self._lock:
            if request.identity_id in self._registered_uavs:
                raise RegistrationRejectedError("ALREADY_REGISTERED")

            # Extract certificate metadata safely
            cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode("utf-8")
            serial_hex = format(certificate.serial_number, "x")

            self._registered_uavs[request.identity_id] = {
                "identity_id": request.identity_id,
                "request_id": request.request_id,
                "certificate_id": serial_hex,
                "certificate": cert_pem,
                "signing_public_key": request.signing_public_key,
                "ecdh_public_key": request.ecdh_public_key,
                "registered_at": time.time(),
                "authentication": (
                    auth_result.to_dict()
                    if hasattr(auth_result, "to_dict")
                    else {"authenticated": True}
                ),
                "status": RegistrationStatus.APPROVED.value,
            }

            self._approved_requests += 1

    # ========================================================
    # RESPONSES
    # ========================================================

    @staticmethod
    def _create_approval_response(
        request: RegistrationRequest,
        certificate: x509.Certificate,
    ) -> RegistrationResponse:

        cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode("utf-8")

        return RegistrationResponse(
            request_id=request.request_id,
            identity_id=request.identity_id,
            status=RegistrationStatus.APPROVED,
            message="UAV registration authenticated and approved.",
            certificate=cert_pem,
            message_type=RegistrationMessageType.REGISTER_ACK,
        )

    @staticmethod
    def _create_rejection_response(
        request: RegistrationRequest,
        reason: str,
    ) -> RegistrationResponse:

        return RegistrationResponse(
            request_id=request.request_id,
            identity_id=request.identity_id,
            status=RegistrationStatus.REJECTED,
            message=f"Registration rejected: {reason}",
            certificate=None,
            message_type=RegistrationMessageType.REGISTER_REJECT,
        )

    # ========================================================
    # REJECTION REASONS
    # ========================================================

    @staticmethod
    def _normalise_rejection_reason(error: Exception) -> str:

        if isinstance(error, RegistrationRejectedError):
            return str(error)
        if isinstance(error, IdentityMismatchError):
            return "INVALID_IDENTITY"
        if isinstance(error, CertificateValidationError):
            return "INVALID_CERTIFICATE"
        return type(error).__name__.upper()

    # ========================================================
    # REGISTRATION QUERIES
    # ========================================================

    def get_registered_uav(self, identity_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            record = self._registered_uavs.get(identity_id)
            return dict(record) if record else None

    def is_registered(self, identity_id: str) -> bool:
        with self._lock:
            return identity_id in self._registered_uavs

    def deregister_uav(self, identity_id: str) -> bool:
        with self._lock:
            if identity_id not in self._registered_uavs:
                return False
            del self._registered_uavs[identity_id]
            return True

    # ========================================================
    # STATISTICS
    # ========================================================

    def get_statistics(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "server_id": self.config.server_id,
                "registered_uavs": len(self._registered_uavs),
                "approved_requests": self._approved_requests,
                "rejected_requests": self._rejected_requests,
                "rejection_reasons": dict(self._rejection_reasons),
                "authentication_statistics": (self.authenticator.get_statistics() if hasattr(self.authenticator, 'get_statistics') else {}),
                "rate_limiter_statistics": (self.rate_limiter.get_statistics() if self.rate_limiter and hasattr(self.rate_limiter, 'get_statistics') else {}),
                "status": "operational",
            }

    # ========================================================
    # SHUTDOWN
    # ========================================================

    def shutdown(self) -> None:
        with self._lock:
            self._registered_uavs.clear()
            if hasattr(self.authenticator, 'clear_replay_cache'):
                self.authenticator.clear_replay_cache()
            if self.rate_limiter and hasattr(self.rate_limiter, 'reset'):
                self.rate_limiter.reset()