
"""
SAR-Sec FANET
Phase 1: Registration Authentication

Responsibilities:
- Validate registration request structure.
- Enforce timestamp freshness.
- Validate nonce format and uniqueness.
- Verify UAV ECDSA signatures.
- Return structured authentication results.

This module does not issue certificates or establish sessions.
Those responsibilities belong to the Authentication Server and CA.
"""

from __future__ import annotations

import base64
import json
import threading
import time

from dataclasses import dataclass
from typing import Any, Dict, Optional, Set

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from protocol.phase1_registration.models import (
    RegistrationRequest,
    RegistrationValidationError,
)


# ============================================================
# EXCEPTIONS
# ============================================================

class AuthenticationError(Exception):
    """Base exception for registration authentication failures."""


class InvalidRegistrationRequest(AuthenticationError):
    """Raised when a registration request is invalid."""


class SignatureVerificationError(AuthenticationError):
    """Raised when a registration signature is invalid."""


class ReplayDetectedError(AuthenticationError):
    """Raised when a previously used nonce or request ID is detected."""


class AuthenticationConfigurationError(AuthenticationError):
    """Raised when authentication configuration is invalid."""


# ============================================================
# AUTHENTICATION RESULT
# ============================================================

@dataclass(frozen=True)
class AuthenticationResult:
    authenticated: bool
    identity_id: str
    request_id: str
    reason: str
    authenticated_at: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "authenticated": self.authenticated,
            "identity_id": self.identity_id,
            "request_id": self.request_id,
            "reason": self.reason,
            "authenticated_at": self.authenticated_at,
        }


# ============================================================
# AUTHENTICATION ENGINE
# ============================================================

class RegistrationAuthenticator:
    """
    Validates and authenticates UAV registration requests.

    The request signature is verified using the signing public key
    included in the request. The Authentication Server must separately
    validate the corresponding certificate and identity before
    accepting the UAV into the network.

    Nonce and request-ID caches are maintained in memory. A production
    deployment should use persistent, shared replay state.
    """

    def __init__(
        self,
        max_timestamp_age: int = 120,
        max_future_skew: int = 30,
        nonce_cache_limit: int = 100_000,
    ) -> None:

        if max_timestamp_age <= 0:
            raise AuthenticationConfigurationError(
                "max_timestamp_age must be positive."
            )

        if max_future_skew < 0:
            raise AuthenticationConfigurationError(
                "max_future_skew cannot be negative."
            )

        if nonce_cache_limit <= 0:
            raise AuthenticationConfigurationError(
                "nonce_cache_limit must be positive."
            )

        self.max_timestamp_age = max_timestamp_age
        self.max_future_skew = max_future_skew
        self.nonce_cache_limit = nonce_cache_limit

        self._used_nonces: Set[str] = set()
        self._used_request_ids: Set[str] = set()

        self._lock = threading.RLock()

        self._statistics = {
            "requests_received": 0,
            "requests_authenticated": 0,
            "requests_rejected": 0,
            "invalid_signatures": 0,
            "replay_attempts": 0,
            "expired_requests": 0,
        }

    # ========================================================
    # PUBLIC AUTHENTICATION INTERFACE
    # ========================================================

    def authenticate(
        self,
        request: RegistrationRequest | Dict[str, Any],
    ) -> AuthenticationResult:
        """
        Authenticate a registration request.

        Raises AuthenticationError subclasses when validation fails.
        """

        with self._lock:
            self._statistics["requests_received"] += 1

            try:
                parsed_request = self._parse_request(request)

                self._validate_request(parsed_request)

                self._validate_timestamp(parsed_request.timestamp)

                self._validate_replay_fields(parsed_request)

                self._verify_signature(parsed_request)

                self._record_request(parsed_request)

                self._statistics["requests_authenticated"] += 1

                return AuthenticationResult(
                    authenticated=True,
                    identity_id=parsed_request.identity_id,
                    request_id=parsed_request.request_id,
                    reason="Registration request authenticated.",
                    authenticated_at=time.time(),
                )

            except AuthenticationError:
                self._statistics["requests_rejected"] += 1
                raise

            except Exception as exc:
                self._statistics["requests_rejected"] += 1

                raise AuthenticationError(
                    f"Registration authentication failed: {exc}"
                ) from exc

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
            try:
                return RegistrationRequest.from_dict(request)
            except RegistrationValidationError as exc:
                raise InvalidRegistrationRequest(str(exc)) from exc

        raise InvalidRegistrationRequest(
            "Request must be a RegistrationRequest or dictionary."
        )

    # ========================================================
    # STRUCTURAL VALIDATION
    # ========================================================

    @staticmethod
    def _validate_request(request: RegistrationRequest) -> None:

        if request.message_type.value != "REGISTER_REQ":
            raise InvalidRegistrationRequest(
                "Unsupported registration message type."
            )

        if not request.identity_id:
            raise InvalidRegistrationRequest(
                "Missing UAV identity."
            )

        if not request.request_id:
            raise InvalidRegistrationRequest(
                "Missing registration request ID."
            )

        if not request.signature:
            raise SignatureVerificationError(
                "Registration request has no digital signature."
            )

    # ========================================================
    # TIMESTAMP VALIDATION
    # ========================================================

    def _validate_timestamp(self, timestamp: float) -> None:

        current_time = time.time()

        if timestamp > current_time + self.max_future_skew:
            raise InvalidRegistrationRequest(
                "Registration timestamp is too far in the future."
            )

        if current_time - timestamp > self.max_timestamp_age:
            self._statistics["expired_requests"] += 1

            raise InvalidRegistrationRequest(
                "Registration request has expired."
            )

    # ========================================================
    # REPLAY VALIDATION
    # ========================================================

    def _validate_replay_fields(
        self,
        request: RegistrationRequest,
    ) -> None:

        try:
            nonce_bytes = base64.b64decode(
                request.nonce,
                validate=True,
            )
        except Exception as exc:
            raise InvalidRegistrationRequest(
                "Invalid registration nonce encoding."
            ) from exc

        if len(nonce_bytes) != 32:
            raise InvalidRegistrationRequest(
                "Registration nonce must contain 32 bytes."
            )

        with self._lock:
            if request.nonce in self._used_nonces:
                self._statistics["replay_attempts"] += 1

                raise ReplayDetectedError(
                    "Registration nonce has already been used."
                )

            if request.request_id in self._used_request_ids:
                self._statistics["replay_attempts"] += 1

                raise ReplayDetectedError(
                    "Registration request ID has already been used."
                )

            if (
                len(self._used_nonces) >= self.nonce_cache_limit
                or len(self._used_request_ids) >= self.nonce_cache_limit
            ):
                raise AuthenticationConfigurationError(
                    "Replay cache capacity reached; authentication paused."
                )

    def _record_request(
        self,
        request: RegistrationRequest,
    ) -> None:

        with self._lock:
            self._used_nonces.add(request.nonce)
            self._used_request_ids.add(request.request_id)

    # ========================================================
    # DIGITAL SIGNATURE VERIFICATION
    # ========================================================

    @staticmethod
    def _verify_signature(
        request: RegistrationRequest,
    ) -> None:
        """
        Verify the ECDSA-SHA256 signature over canonical request data.

        signing_public_key and signature are Base64-encoded values.
        The public key must be a PEM-encoded EC public key.
        """

        try:
            public_key_pem = base64.b64decode(
                request.signing_public_key,
                validate=True,
            )

            signature_bytes = base64.b64decode(
                request.signature,
                validate=True,
            )

            public_key = serialization.load_pem_public_key(
                public_key_pem
            )

            if not isinstance(public_key, ec.EllipticCurvePublicKey):
                raise SignatureVerificationError(
                    "Signing public key is not an elliptic-curve key."
                )

            if not isinstance(public_key.curve, ec.SECP256R1):
                raise SignatureVerificationError(
                    "Unsupported signing curve; SECP256R1 is required."
                )

            public_key.verify(
                signature_bytes,
                request.signing_bytes(),
                ec.ECDSA(hashes.SHA256()),
            )

        except InvalidSignature as exc:
            raise SignatureVerificationError(
                "Registration digital signature is invalid."
            ) from exc

        except SignatureVerificationError:
            raise

        except Exception as exc:
            raise SignatureVerificationError(
                f"Unable to verify registration signature: {exc}"
            ) from exc

    # ========================================================
    # STATISTICS AND MAINTENANCE
    # ========================================================

    def get_statistics(self) -> Dict[str, int]:
        with self._lock:
            return {
                **self._statistics,
                "cached_nonces": len(self._used_nonces),
                "cached_request_ids": len(self._used_request_ids),
            }

    def reset_statistics(self) -> None:
        with self._lock:
            for key in self._statistics:
                self._statistics[key] = 0

    def clear_replay_cache(self) -> None:
        """
        Clear in-memory replay state.

        Use only in controlled tests or when resetting the simulation.
        Do not call during normal operation.
        """

        with self._lock:
            self._used_nonces.clear()
            self._used_request_ids.clear()
