
"""
SAR-Sec FANET
Phase 2: Ticket Request

Builds and signs authorization ticket requests from registered UAVs.

Cryptographic requirements:
- ECDSA SECP256R1
- SHA-256
- 32-byte cryptographically random nonce

The UAVNode retains control of its private signing key.
"""

from __future__ import annotations

import base64
import json
import secrets
import time
import uuid

from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from core.uav_node import UAVNode


# ============================================================
# EXCEPTIONS
# ============================================================

class TicketRequestError(Exception):
    """Base exception for ticket request failures."""


class TicketRequestValidationError(TicketRequestError):
    """Raised when ticket request data is invalid."""


class TicketRequestSigningError(TicketRequestError):
    """Raised when ticket request signing fails."""


# ============================================================
# TICKET REQUEST MODEL
# ============================================================

@dataclass
class TicketRequest:
    """
    Represents a signed UAV authorization ticket request.

    The signature covers all fields except the signature itself.
    """

    identity_id: str

    request_id: str = field(
        default_factory=lambda: str(uuid.uuid4())
    )

    timestamp: float = field(default_factory=time.time)

    nonce: str = field(
        default_factory=lambda: base64.b64encode(
            secrets.token_bytes(32)
        ).decode("ascii")
    )

    certificate: Optional[str] = None

    requested_permissions: list[str] = field(
        default_factory=lambda: ["COMMUNICATE"]
    )

    message_type: str = "TICKET_REQ"

    version: str = "1.0"

    signature: Optional[str] = None

    def __post_init__(self) -> None:

        if not isinstance(self.identity_id, str) or not self.identity_id.strip():
            raise TicketRequestValidationError(
                "identity_id must be a non-empty string."
            )

        if not isinstance(self.request_id, str) or not self.request_id.strip():
            raise TicketRequestValidationError(
                "request_id must be a non-empty string."
            )

        if (
            isinstance(self.timestamp, bool)
            or not isinstance(self.timestamp, (int, float))
            or self.timestamp <= 0
        ):
            raise TicketRequestValidationError(
                "timestamp must be a positive numeric value."
            )

        try:
            nonce_bytes = base64.b64decode(
                self.nonce,
                validate=True,
            )
        except Exception as exc:
            raise TicketRequestValidationError(
                "nonce must be valid Base64."
            ) from exc

        if len(nonce_bytes) != 32:
            raise TicketRequestValidationError(
                "nonce must contain exactly 32 bytes."
            )

        if self.message_type != "TICKET_REQ":
            raise TicketRequestValidationError(
                "Invalid ticket request message type."
            )

        if not isinstance(self.requested_permissions, list):
            raise TicketRequestValidationError(
                "requested_permissions must be a list."
            )

        if not self.requested_permissions:
            raise TicketRequestValidationError(
                "At least one permission must be requested."
            )

        for permission in self.requested_permissions:
            if not isinstance(permission, str) or not permission.strip():
                raise TicketRequestValidationError(
                    "Permissions must be non-empty strings."
                )

        if self.certificate is not None:
            if not isinstance(self.certificate, str):
                raise TicketRequestValidationError(
                    "certificate must be PEM text."
                )

        if self.signature is not None:
            try:
                base64.b64decode(self.signature, validate=True)
            except Exception as exc:
                raise TicketRequestValidationError(
                    "signature must be valid Base64."
                ) from exc

    def unsigned_dict(self) -> Dict[str, Any]:
        return {
            "message_type": self.message_type,
            "request_id": self.request_id,
            "identity_id": self.identity_id,
            "timestamp": self.timestamp,
            "nonce": self.nonce,
            "certificate": self.certificate,
            "requested_permissions": sorted(
                set(self.requested_permissions)
            ),
            "version": self.version,
        }

    def signing_bytes(self) -> bytes:
        return json.dumps(
            self.unsigned_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")

    def to_dict(self) -> Dict[str, Any]:
        data = self.unsigned_dict()
        data["signature"] = self.signature
        return data

    def to_json(self) -> str:
        return json.dumps(
            self.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TicketRequest":
        if not isinstance(data, dict):
            raise TicketRequestValidationError(
                "Ticket request must be a dictionary."
            )

        try:
            return cls(
                identity_id=data["identity_id"],
                request_id=data["request_id"],
                timestamp=data["timestamp"],
                nonce=data["nonce"],
                certificate=data.get("certificate"),
                requested_permissions=data.get(
                    "requested_permissions",
                    ["COMMUNICATE"],
                ),
                message_type=data.get(
                    "message_type",
                    "TICKET_REQ",
                ),
                version=data.get("version", "1.0"),
                signature=data.get("signature"),
            )

        except KeyError as exc:
            raise TicketRequestValidationError(
                f"Missing ticket request field: {exc.args[0]}"
            ) from exc

    @classmethod
    def from_json(cls, raw_json: str) -> "TicketRequest":
        try:
            data = json.loads(raw_json)
        except (TypeError, json.JSONDecodeError) as exc:
            raise TicketRequestValidationError(
                "Invalid ticket request JSON."
            ) from exc

        return cls.from_dict(data)


# ============================================================
# TICKET REQUEST BUILDER
# ============================================================

class TicketRequestBuilder:
    """
    Creates and signs ticket requests for a UAV.

    The request signature is generated through UAVNode.sign_data().
    """

    def __init__(
        self,
        uav_node: UAVNode,
        certificate: Optional[str] = None,
    ) -> None:

        if uav_node is None:
            raise TicketRequestError(
                "UAVNode instance is required."
            )

        self.uav = uav_node
        self.certificate = certificate

        self._last_request: Optional[TicketRequest] = None

    def _get_certificate(self) -> Optional[str]:
        if self.certificate:
            return self.certificate

        # The UAVNode may expose its installed certificate through
        # get_certificate(). If it does not, the caller must supply it.
        getter = getattr(self.uav, "get_certificate", None)

        if callable(getter):
            certificate = getter()

            if isinstance(certificate, bytes):
                return certificate.decode("utf-8")

            if isinstance(certificate, str):
                return certificate

        return None

    def _sign_request(self, request: TicketRequest) -> str:

        try:
            signature = self.uav.sign_data(
                request.signing_bytes()
            )

            if not isinstance(signature, bytes):
                raise TicketRequestSigningError(
                    "UAVNode.sign_data() must return bytes."
                )

            public_key = self.uav.get_signing_public_key()

            if isinstance(public_key, ec.EllipticCurvePublicKey):
                signing_public_key = public_key

            elif isinstance(public_key, bytes):
                signing_public_key = serialization.load_pem_public_key(
                    public_key
                )

            elif isinstance(public_key, str):
                try:
                    decoded = base64.b64decode(
                        public_key,
                        validate=True,
                    )

                    if decoded.startswith(b"-----BEGIN"):
                        public_key = decoded

                except Exception:
                    pass

                signing_public_key = serialization.load_pem_public_key(
                    public_key.encode("utf-8")
                    if isinstance(public_key, str)
                    else public_key
                )

            else:
                raise TicketRequestSigningError(
                    "Unsupported UAV public-key format."
                )

            if not isinstance(
                signing_public_key,
                ec.EllipticCurvePublicKey,
            ):
                raise TicketRequestSigningError(
                    "UAV signing key must be an EC public key."
                )

            signing_public_key.verify(
                signature,
                request.signing_bytes(),
                ec.ECDSA(hashes.SHA256()),
            )

            return base64.b64encode(signature).decode("ascii")

        except InvalidSignature as exc:
            raise TicketRequestSigningError(
                "Ticket request signature verification failed."
            ) from exc

        except TicketRequestSigningError:
            raise

        except Exception as exc:
            raise TicketRequestSigningError(
                f"Unable to sign ticket request: {exc}"
            ) from exc

    def create_request(
        self,
        permissions: Optional[list[str]] = None,
    ) -> TicketRequest:

        try:
            identity_id = self.uav.get_identity()

            request = TicketRequest(
                identity_id=identity_id,
                certificate=self._get_certificate(),
                requested_permissions=(
                    permissions or ["COMMUNICATE"]
                ),
            )

            request.signature = self._sign_request(request)

            self._last_request = request

            return request

        except TicketRequestError:
            raise

        except Exception as exc:
            raise TicketRequestError(
                f"Unable to create ticket request: {exc}"
            ) from exc

    def create_request_dict(
        self,
        permissions: Optional[list[str]] = None,
    ) -> Dict[str, Any]:

        return self.create_request(permissions).to_dict()

    def create_request_json(
        self,
        permissions: Optional[list[str]] = None,
    ) -> str:

        return self.create_request(permissions).to_json()

    def get_last_request(self) -> Optional[TicketRequest]:
        return self._last_request

    def clear_last_request(self) -> None:
        self._last_request = None
