
"""
SAR-Sec FANET
Phase 1: Registration Request Generator

Responsibilities:
- Construct UAV registration requests.
- Retrieve the UAV signing and ECDH public keys.
- Generate a unique request identifier and nonce.
- Sign the canonical registration request using ECDSA-SHA256.
- Produce a request dictionary compatible with the GCS registration interface.

Private keys remain inside the UAVNode.
"""

from __future__ import annotations

import base64
import time
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from core.uav_node import UAVNode

from protocol.phase1_registration.models import (
    RegistrationRequest,
    RegistrationMessageType,
)


# ============================================================
# EXCEPTIONS
# ============================================================

class RegistrationRequestError(Exception):
    """Base exception for registration request generation."""


class RegistrationKeyError(RegistrationRequestError):
    """Raised when UAV signing keys cannot be accessed."""


class RegistrationSigningError(RegistrationRequestError):
    """Raised when registration request signing fails."""


# ============================================================
# REGISTRATION REQUEST BUILDER
# ============================================================

class RegistrationRequestBuilder:
    """
    Builds signed registration requests for a UAV.

    The UAVNode is responsible for private-key protection.
    This class requests signatures through its sign_data() method.
    """

    def __init__(
        self,
        uav_node: UAVNode,
        protocol_version: str = "1.0",
    ) -> None:

        if uav_node is None:
            raise RegistrationRequestError(
                "A UAVNode instance is required."
            )

        self.uav = uav_node
        self.protocol_version = protocol_version

        self._last_request: Optional[RegistrationRequest] = None

    # ========================================================
    # PUBLIC KEY RETRIEVAL
    # ========================================================

    def _get_public_key_pem(
        self,
        key: Any,
        key_name: str,
    ) -> str:
        """
        Normalize a public key to Base64-encoded PEM.

        Accepted inputs:
        - Cryptography public-key objects.
        - PEM bytes.
        - PEM strings.
        - Already Base64-encoded PEM strings.
        """

        if isinstance(key, ec.EllipticCurvePublicKey):
            pem = key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )

        elif isinstance(key, bytes):
            pem = key

        elif isinstance(key, str):
            try:
                decoded = base64.b64decode(key, validate=True)

                if decoded.startswith(b"-----BEGIN"):
                    pem = decoded
                else:
                    pem = key.encode("utf-8")

            except Exception:
                pem = key.encode("utf-8")

        else:
            raise RegistrationKeyError(
                f"Unsupported {key_name} format."
            )

        if not pem.startswith(b"-----BEGIN"):
            raise RegistrationKeyError(
                f"{key_name} must contain PEM-encoded public-key data."
            )

        try:
            loaded = serialization.load_pem_public_key(pem)

            if not isinstance(loaded, ec.EllipticCurvePublicKey):
                raise RegistrationKeyError(
                    f"{key_name} must be an elliptic-curve public key."
                )

            if not isinstance(loaded.curve, ec.SECP256R1):
                raise RegistrationKeyError(
                    f"{key_name} must use SECP256R1."
                )

        except RegistrationKeyError:
            raise

        except Exception as exc:
            raise RegistrationKeyError(
                f"Unable to parse {key_name}: {exc}"
            ) from exc

        return base64.b64encode(pem).decode("ascii")

    def _get_signing_public_key(self) -> str:
        try:
            key = self.uav.get_signing_public_key()

            return self._get_public_key_pem(
                key,
                "signing public key",
            )

        except Exception as exc:
            raise RegistrationKeyError(
                f"Unable to retrieve UAV signing public key: {exc}"
            ) from exc

    def _get_ecdh_public_key(self) -> str:
        try:
            key = self.uav.get_ecdh_public_key()

            return self._get_public_key_pem(
                key,
                "ECDH public key",
            )

        except Exception as exc:
            raise RegistrationKeyError(
                f"Unable to retrieve UAV ECDH public key: {exc}"
            ) from exc

    # ========================================================
    # SIGNATURE GENERATION
    # ========================================================

    def _sign_request(
        self,
        request: RegistrationRequest,
    ) -> str:
        """
        Sign canonical registration request bytes.

        Expected signature algorithm:
            ECDSA with SHA-256

        The UAVNode owns the private key and performs signing.
        """

        signing_data = request.signing_bytes()

        try:
            signature = self.uav.sign_data(signing_data)

            if not isinstance(signature, bytes):
                raise RegistrationSigningError(
                    "UAV sign_data() must return signature bytes."
                )

            # Verify that the signature corresponds to the public key
            # included in this registration request.
            public_key_pem = base64.b64decode(
                request.signing_public_key,
                validate=True,
            )

            public_key = serialization.load_pem_public_key(
                public_key_pem
            )

            public_key.verify(
                signature,
                signing_data,
                ec.ECDSA(hashes.SHA256()),
            )

            return base64.b64encode(signature).decode("ascii")

        except InvalidSignature as exc:
            raise RegistrationSigningError(
                "Generated signature does not match the UAV public key."
            ) from exc

        except RegistrationSigningError:
            raise

        except Exception as exc:
            raise RegistrationSigningError(
                f"Unable to sign registration request: {exc}"
            ) from exc

    # ========================================================
    # REQUEST CREATION
    # ========================================================

    def create_request(self) -> RegistrationRequest:
        """
        Construct and sign a new UAV registration request.
        """

        try:
            identity_id = self.uav.get_identity()

            if not isinstance(identity_id, str) or not identity_id.strip():
                raise RegistrationRequestError(
                    "UAV identity is missing or invalid."
                )

            signing_public_key = self._get_signing_public_key()
            ecdh_public_key = self._get_ecdh_public_key()

            request = RegistrationRequest(
                identity_id=identity_id,
                signing_public_key=signing_public_key,
                ecdh_public_key=ecdh_public_key,
                timestamp=time.time(),
                message_type=RegistrationMessageType.REGISTER_REQ,
                version=self.protocol_version,
            )

            signature = self._sign_request(request)

            request.signature = signature

            self._last_request = request

            return request

        except RegistrationRequestError:
            raise

        except Exception as exc:
            raise RegistrationRequestError(
                f"Registration request creation failed: {exc}"
            ) from exc

    # ========================================================
    # SERIALIZATION
    # ========================================================

    def create_request_dict(self) -> Dict[str, Any]:
        """
        Return a dictionary compatible with the GCS registration
        request contract.

        The GCS currently expects these fields:
        message_type, request_id, identity_id, signing_public_key,
        ecdh_public_key, timestamp, nonce and signature.
        """

        request = self.create_request()

        return request.to_dict()

    def create_request_json(self) -> str:
        """Create a signed registration request as JSON."""

        request = self.create_request()

        return request.to_json()

    # ========================================================
    # REQUEST ACCESS
    # ========================================================

    def get_last_request(self) -> Optional[RegistrationRequest]:
        return self._last_request

    def get_last_request_id(self) -> Optional[str]:
        if self._last_request is None:
            return None

        return self._last_request.request_id

    def clear_last_request(self) -> None:
        self._last_request = None
