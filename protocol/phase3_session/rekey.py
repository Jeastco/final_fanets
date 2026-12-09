
"""
SAR-Sec FANET
Phase 3: Session Rekeying

Responsible for generating, deriving, confirming and installing
replacement session keys.

Cryptographic design:
    Key agreement: ECDH SECP256R1
    Key derivation: HKDF-SHA256
    Session key: 256 bits
    Key confirmation: HMAC-SHA256

Security requirements:
    - Rekey requests are bound to an existing session.
    - Each rekey operation uses fresh ECDH material.
    - Both endpoints derive the replacement key independently.
    - Key confirmation uses a separately derived confirmation key.
    - Previous keys are not silently reused after failed rekeying.

This module performs local protocol operations. Network transport
and authenticated message exchange are handled by the caller.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
import uuid
import threading

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# ============================================================
# EXCEPTIONS
# ============================================================

class RekeyError(Exception):
    """Base exception for rekeying failures."""


class RekeyValidationError(RekeyError):
    """Invalid rekey parameters."""


class RekeyStateError(RekeyError):
    """Invalid rekey state transition."""


class RekeyAuthenticationError(RekeyError):
    """Key confirmation or authentication failure."""


class RekeyExchangeError(RekeyError):
    """ECDH key exchange failure."""


# ============================================================
# ENUMERATIONS
# ============================================================

class RekeyState(str, Enum):

    IDLE = "IDLE"

    INITIATED = "INITIATED"

    RESPONSE_RECEIVED = "RESPONSE_RECEIVED"

    KEY_DERIVED = "KEY_DERIVED"

    CONFIRMED = "CONFIRMED"

    COMPLETED = "COMPLETED"

    FAILED = "FAILED"

    EXPIRED = "EXPIRED"


class RekeyRole(str, Enum):

    INITIATOR = "INITIATOR"

    RESPONDER = "RESPONDER"


# ============================================================
# CONFIGURATION
# ============================================================

@dataclass(frozen=True)
class RekeyConfig:

    key_length: int = 32

    nonce_length: int = 32

    maximum_clock_skew: int = 60

    operation_timeout: int = 120

    protocol_name: str = "SAR-SEC-FANET"

    protocol_version: str = "1.0"

    def __post_init__(self):

        if self.key_length != 32:
            raise RekeyValidationError(
                "Session key length must be 32 bytes."
            )

        if self.nonce_length != 32:
            raise RekeyValidationError(
                "Rekey nonce length must be 32 bytes."
            )

        if self.maximum_clock_skew <= 0:
            raise RekeyValidationError(
                "Maximum clock skew must be positive."
            )

        if self.operation_timeout <= 0:
            raise RekeyValidationError(
                "Operation timeout must be positive."
            )


# ============================================================
# REKEY REQUEST
# ============================================================

@dataclass(frozen=True)
class RekeyRequest:

    session_id: str

    rekey_id: str

    initiator_id: str

    responder_id: str

    ephemeral_public_key: str

    nonce: str

    timestamp: float

    key_generation: int

    protocol_version: str = "1.0"

    message_type: str = "REKEY_REQUEST"

    def unsigned_dict(self) -> Dict[str, Any]:

        return {
            "session_id": self.session_id,
            "rekey_id": self.rekey_id,
            "initiator_id": self.initiator_id,
            "responder_id": self.responder_id,
            "ephemeral_public_key": self.ephemeral_public_key,
            "nonce": self.nonce,
            "timestamp": self.timestamp,
            "key_generation": self.key_generation,
            "protocol_version": self.protocol_version,
            "message_type": self.message_type,
        }

    def signing_bytes(self) -> bytes:

        return json.dumps(
            self.unsigned_dict(),
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")

    def to_dict(self) -> Dict[str, Any]:

        return self.unsigned_dict()

    def to_json(self) -> str:

        return json.dumps(
            self.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
        )

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RekeyRequest":

        try:
            request = cls(**data)
        except (TypeError, ValueError) as exc:
            raise RekeyValidationError(
                "Invalid rekey request."
            ) from exc

        request.validate()

        return request

    def validate(self):

        required = (
            self.session_id,
            self.rekey_id,
            self.initiator_id,
            self.responder_id,
            self.ephemeral_public_key,
            self.nonce,
        )

        if any(
            not isinstance(value, str) or not value.strip()
            for value in required
        ):
            raise RekeyValidationError(
                "Missing required rekey request fields."
            )

        if self.initiator_id == self.responder_id:
            raise RekeyValidationError(
                "Rekey participants must be different."
            )

        if (
            isinstance(self.key_generation, bool)
            or not isinstance(self.key_generation, int)
            or self.key_generation < 1
        ):
            raise RekeyValidationError(
                "Invalid key generation."
            )

        if (
            isinstance(self.timestamp, bool)
            or not isinstance(self.timestamp, (int, float))
            or not 0 < self.timestamp < float("inf")
        ):
            raise RekeyValidationError(
                "Invalid timestamp."
            )

        try:
            nonce = base64.b64decode(
                self.nonce,
                validate=True,
            )

        except Exception as exc:
            raise RekeyValidationError(
                "Invalid nonce encoding."
            ) from exc

        if len(nonce) != 32:
            raise RekeyValidationError(
                "Rekey nonce must be 32 bytes."
            )


# ============================================================
# REKEY RESPONSE
# ============================================================

@dataclass(frozen=True)
class RekeyResponse:

    session_id: str

    rekey_id: str

    initiator_id: str

    responder_id: str

    ephemeral_public_key: str

    nonce: str

    timestamp: float

    key_generation: int

    accepted: bool = True

    message: str = "Rekey accepted"

    protocol_version: str = "1.0"

    message_type: str = "REKEY_RESPONSE"

    def unsigned_dict(self) -> Dict[str, Any]:

        return {
            "session_id": self.session_id,
            "rekey_id": self.rekey_id,
            "initiator_id": self.initiator_id,
            "responder_id": self.responder_id,
            "ephemeral_public_key": self.ephemeral_public_key,
            "nonce": self.nonce,
            "timestamp": self.timestamp,
            "key_generation": self.key_generation,
            "accepted": self.accepted,
            "message": self.message,
            "protocol_version": self.protocol_version,
            "message_type": self.message_type,
        }

    def signing_bytes(self) -> bytes:

        return json.dumps(
            self.unsigned_dict(),
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")

    def to_dict(self) -> Dict[str, Any]:

        return self.unsigned_dict()

    def to_json(self) -> str:

        return json.dumps(
            self.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
        )

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RekeyResponse":

        try:
            response = cls(**data)
        except (TypeError, ValueError) as exc:
            raise RekeyValidationError(
                "Invalid rekey response."
            ) from exc

        response.validate()

        return response

    def validate(self):

        if not self.session_id or not self.rekey_id:
            raise RekeyValidationError(
                "Missing session or rekey identifier."
            )

        if not self.initiator_id or not self.responder_id:
            raise RekeyValidationError(
                "Missing rekey participant."
            )

        if not isinstance(self.accepted, bool):
            raise RekeyValidationError(
                "Invalid acceptance status."
            )

        if (
            isinstance(self.key_generation, bool)
            or not isinstance(self.key_generation, int)
            or self.key_generation < 1
        ):
            raise RekeyValidationError(
                "Invalid key generation."
            )

        if (
            isinstance(self.timestamp, bool)
            or not isinstance(self.timestamp, (int, float))
            or not 0 < self.timestamp < float("inf")
        ):
            raise RekeyValidationError(
                "Invalid response timestamp."
            )

        try:
            nonce = base64.b64decode(
                self.nonce,
                validate=True,
            )

        except Exception as exc:
            raise RekeyValidationError(
                "Invalid response nonce."
            ) from exc

        if len(nonce) != 32:
            raise RekeyValidationError(
                "Response nonce must be 32 bytes."
            )


# ============================================================
# REKEY RESULT
# ============================================================

@dataclass
class RekeyResult:

    session_id: str

    rekey_id: str

    key_generation: int

    session_key: bytes

    confirmation_key: bytes

    transcript_hash: bytes

    state: RekeyState = RekeyState.KEY_DERIVED

    created_at: float = 0.0

    def __post_init__(self):

        if self.created_at == 0.0:
            self.created_at = time.time()


# ============================================================
# REKEY MANAGER
# ============================================================

class RekeyManager:

    def __init__(
        self,
        session_id: str,
        local_identity: str,
        peer_identity: str,
        current_generation: int = 1,
        config: Optional[RekeyConfig] = None,
    ):

        if not session_id:
            raise RekeyValidationError(
                "Session ID is required."
            )

        if not local_identity or not peer_identity:
            raise RekeyValidationError(
                "Both participant identities are required."
            )

        if local_identity == peer_identity:
            raise RekeyValidationError(
                "Participants must be different."
            )

        if (
            isinstance(current_generation, bool)
            or not isinstance(current_generation, int)
            or current_generation < 1
        ):
            raise RekeyValidationError(
                "Invalid current key generation."
            )

        self.session_id = session_id

        self.local_identity = local_identity

        self.peer_identity = peer_identity

        self.current_generation = current_generation

        self.config = config or RekeyConfig()

        self._state = RekeyState.IDLE

        self._private_key = None

        self._request = None

        self._response = None

        self._result = None

        self._created_at = None

        self._lock = threading.RLock()

        self._statistics = {
            "rekey_attempts": 0,
            "successful_rekeys": 0,
            "failed_rekeys": 0,
        }

    # ========================================================
    # ECDH HELPERS
    # ========================================================

    @staticmethod
    def _generate_ephemeral_key():
        return ec.generate_private_key(
            ec.SECP256R1()
        )

    @staticmethod
    def _serialize_public_key(public_key) -> str:

        pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        return base64.b64encode(pem).decode("ascii")

    @staticmethod
    def _load_public_key(encoded_key: str):

        try:
            pem = base64.b64decode(
                encoded_key,
                validate=True,
            )

            public_key = serialization.load_pem_public_key(
                pem
            )

        except Exception as exc:
            raise RekeyExchangeError(
                "Unable to load peer ECDH public key."
            ) from exc

        if not isinstance(
            public_key,
            ec.EllipticCurvePublicKey,
        ):
            raise RekeyExchangeError(
                "Peer key is not an EC public key."
            )

        if not isinstance(
            public_key.curve,
            ec.SECP256R1,
        ):
            raise RekeyExchangeError(
                "Unsupported ECDH curve."
            )

        return public_key

    # ========================================================
    # INITIATE REKEY
    # ========================================================

    def initiate_rekey(self) -> RekeyRequest:

        with self._lock:

            if self._state not in (
                RekeyState.IDLE,
                RekeyState.COMPLETED,
                RekeyState.FAILED,
                RekeyState.EXPIRED,
            ):
                raise RekeyStateError(
                    "Another rekey operation is already active."
                )

            self._private_key = self._generate_ephemeral_key()

            public_key = self._serialize_public_key(
                self._private_key.public_key()
            )

            nonce = secrets.token_bytes(
                self.config.nonce_length
            )

            request = RekeyRequest(
                session_id=self.session_id,
                rekey_id=str(uuid.uuid4()),
                initiator_id=self.local_identity,
                responder_id=self.peer_identity,
                ephemeral_public_key=public_key,
                nonce=base64.b64encode(
                    nonce
                ).decode("ascii"),
                timestamp=time.time(),
                key_generation=self.current_generation + 1,
                protocol_version=self.config.protocol_version,
            )

            request.validate()

            self._request = request

            self._response = None

            self._result = None

            self._created_at = time.time()

            self._state = RekeyState.INITIATED

            self._statistics["rekey_attempts"] += 1

            return request

    # ========================================================
    # RESPOND TO REKEY
    # ========================================================

    def respond_to_rekey(
        self,
        request: RekeyRequest,
    ) -> tuple[RekeyResponse, RekeyResult]:

        if isinstance(request, dict):
            request = RekeyRequest.from_dict(request)

        if not isinstance(request, RekeyRequest):
            raise RekeyValidationError(
                "Invalid rekey request object."
            )

        request.validate()

        with self._lock:

            if self._state in (
                RekeyState.INITIATED,
                RekeyState.RESPONSE_RECEIVED,
                RekeyState.KEY_DERIVED,
            ):
                raise RekeyStateError(
                    "A local rekey operation is already pending."
                )

            self._validate_request(request)

            private_key = self._generate_ephemeral_key()

            public_key = self._serialize_public_key(
                private_key.public_key()
            )

            responder_nonce = secrets.token_bytes(
                self.config.nonce_length
            )

            response = RekeyResponse(
                session_id=self.session_id,
                rekey_id=request.rekey_id,
                initiator_id=request.initiator_id,
                responder_id=request.responder_id,
                ephemeral_public_key=public_key,
                nonce=base64.b64encode(
                    responder_nonce
                ).decode("ascii"),
                timestamp=time.time(),
                key_generation=request.key_generation,
                accepted=True,
                protocol_version=self.config.protocol_version,
            )

            response.validate()

            result = self._derive_result(
                private_key=private_key,
                peer_public_key=request.ephemeral_public_key,
                request=request,
                response=response,
            )

            self._request = request

            self._response = response

            self._result = result

            self._created_at = time.time()

            self._state = RekeyState.KEY_DERIVED

            return response, result

    # ========================================================
    # PROCESS REKEY RESPONSE
    # ========================================================

    def process_rekey_response(
        self,
        response: RekeyResponse,
    ) -> RekeyResult:

        if isinstance(response, dict):
            response = RekeyResponse.from_dict(response)

        if not isinstance(response, RekeyResponse):
            raise RekeyValidationError(
                "Invalid rekey response object."
            )

        response.validate()

        with self._lock:

            if self._state != RekeyState.INITIATED:
                raise RekeyStateError(
                    "No rekey request is pending."
                )

            if self._request is None or self._private_key is None:
                raise RekeyStateError(
                    "Rekey request state is incomplete."
                )

            self._check_timeout()

            if not response.accepted:
                self._fail_rekey()
                raise RekeyError(
                    "Peer rejected the rekey operation."
                )

            if response.session_id != self.session_id:
                raise RekeyValidationError(
                    "Session identifier mismatch."
                )

            if response.rekey_id != self._request.rekey_id:
                raise RekeyValidationError(
                    "Rekey identifier mismatch."
                )

            if response.initiator_id != self.local_identity:
                raise RekeyValidationError(
                    "Unexpected initiator identity."
                )

            if response.responder_id != self.peer_identity:
                raise RekeyValidationError(
                    "Unexpected responder identity."
                )

            if (
                response.key_generation
                != self._request.key_generation
            ):
                raise RekeyValidationError(
                    "Key generation mismatch."
                )

            if (
                response.protocol_version
                != self.config.protocol_version
            ):
                raise RekeyValidationError(
                    "Protocol version mismatch."
                )

            self._validate_timestamp(response.timestamp)

            result = self._derive_result(
                private_key=self._private_key,
                peer_public_key=response.ephemeral_public_key,
                request=self._request,
                response=response,
            )

            self._response = response

            self._result = result

            self._state = RekeyState.KEY_DERIVED

            return result

    # ========================================================
    # REQUEST VALIDATION
    # ========================================================

    def _validate_request(self, request: RekeyRequest):

        if request.session_id != self.session_id:
            raise RekeyValidationError(
                "Session identifier mismatch."
            )

        if request.initiator_id != self.peer_identity:
            raise RekeyValidationError(
                "Unexpected rekey initiator."
            )

        if request.responder_id != self.local_identity:
            raise RekeyValidationError(
                "Unexpected rekey responder."
            )

        if (
            request.key_generation
            != self.current_generation + 1
        ):
            raise RekeyValidationError(
                "Unexpected key generation."
            )

        if request.protocol_version != self.config.protocol_version:
            raise RekeyValidationError(
                "Protocol version mismatch."
            )

        self._validate_timestamp(request.timestamp)

    def _validate_timestamp(self, timestamp: float):

        difference = abs(time.time() - timestamp)

        if difference > self.config.maximum_clock_skew:
            raise RekeyValidationError(
                "Rekey message timestamp is outside allowed clock skew."
            )

    # ========================================================
    # KEY DERIVATION
    # ========================================================

    def _derive_result(
        self,
        private_key,
        peer_public_key: str,
        request: RekeyRequest,
        response: RekeyResponse,
    ) -> RekeyResult:

        peer_key = self._load_public_key(
            peer_public_key
        )

        try:
            shared_secret = private_key.exchange(
                ec.ECDH(),
                peer_key,
            )

        except Exception as exc:
            raise RekeyExchangeError(
                "ECDH shared-secret derivation failed."
            ) from exc

        initiator_nonce = base64.b64decode(
            request.nonce,
            validate=True,
        )

        responder_nonce = base64.b64decode(
            response.nonce,
            validate=True,
        )

        transcript = {
            "protocol": self.config.protocol_name,
            "version": self.config.protocol_version,
            "session_id": self.session_id,
            "rekey_id": request.rekey_id,
            "initiator_id": request.initiator_id,
            "responder_id": request.responder_id,
            "initiator_public_key": request.ephemeral_public_key,
            "responder_public_key": response.ephemeral_public_key,
            "initiator_nonce": request.nonce,
            "responder_nonce": response.nonce,
            "key_generation": request.key_generation,
        }

        transcript_bytes = json.dumps(
            transcript,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        transcript_hash = hashlib.sha256(
            transcript_bytes
        ).digest()

        salt = hashlib.sha256(
            initiator_nonce + responder_nonce
        ).digest()

        derived_material = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=salt,
            info=(
                self.config.protocol_name.encode("utf-8")
                + b"|"
                + self.session_id.encode("utf-8")
                + b"|"
                + request.rekey_id.encode("utf-8")
                + b"|"
                + transcript_hash
            ),
        ).derive(shared_secret)

        session_key = derived_material[:32]

        confirmation_key = derived_material[32:]

        return RekeyResult(
            session_id=self.session_id,
            rekey_id=request.rekey_id,
            key_generation=request.key_generation,
            session_key=session_key,
            confirmation_key=confirmation_key,
            transcript_hash=transcript_hash,
            state=RekeyState.KEY_DERIVED,
        )

    # ========================================================
    # KEY CONFIRMATION
    # ========================================================

    def create_key_confirmation(
        self,
        role: RekeyRole,
    ) -> str:

        with self._lock:

            if self._result is None:
                raise RekeyStateError(
                    "No derived replacement key is available."
                )

            if self._state not in (
                RekeyState.KEY_DERIVED,
                RekeyState.CONFIRMED,
            ):
                raise RekeyStateError(
                    "Rekey is not ready for key confirmation."
                )

            if not isinstance(role, RekeyRole):
                raise RekeyValidationError(
                    "Invalid confirmation role."
                )

            confirmation_data = (
                b"SAR-SEC-REKEY-CONFIRM|"
                + role.value.encode("ascii")
                + b"|"
                + self._result.transcript_hash
            )

            digest = hmac.new(
                self._result.confirmation_key,
                confirmation_data,
                hashlib.sha256,
            ).digest()

            return base64.b64encode(
                digest
            ).decode("ascii")

    def verify_key_confirmation(
        self,
        confirmation: str,
        peer_role: RekeyRole,
    ) -> bool:

        with self._lock:

            if self._result is None:
                raise RekeyStateError(
                    "No derived replacement key is available."
                )

            if not isinstance(peer_role, RekeyRole):
                raise RekeyValidationError(
                    "Invalid peer confirmation role."
                )

            if not isinstance(confirmation, str):
                raise RekeyAuthenticationError(
                    "Invalid confirmation format."
                )

            expected = self.create_key_confirmation(
                peer_role
            )

            if not hmac.compare_digest(
                expected,
                confirmation,
            ):
                self._fail_rekey()

                raise RekeyAuthenticationError(
                    "Replacement key confirmation failed."
                )

            self._state = RekeyState.CONFIRMED

            self._result.state = RekeyState.CONFIRMED

            return True

    # ========================================================
    # COMPLETE REKEY
    # ========================================================

    def complete_rekey(self) -> RekeyResult:

        with self._lock:

            if self._state != RekeyState.CONFIRMED:
                raise RekeyStateError(
                    "Key confirmation must succeed before completion."
                )

            if self._result is None:
                raise RekeyStateError(
                    "No replacement key is available."
                )

            self.current_generation = (
                self._result.key_generation
            )

            self._result.state = RekeyState.COMPLETED

            self._state = RekeyState.COMPLETED

            self._statistics["successful_rekeys"] += 1

            self._private_key = None

            return self._result

    # ========================================================
    # TIMEOUT AND FAILURE
    # ========================================================

    def _check_timeout(self):

        if self._created_at is None:
            raise RekeyStateError(
                "Rekey operation has no creation timestamp."
            )

        elapsed = time.time() - self._created_at

        if elapsed > self.config.operation_timeout:

            self._state = RekeyState.EXPIRED

            self._private_key = None

            self._statistics["failed_rekeys"] += 1

            raise RekeyStateError(
                "Rekey operation expired."
            )

    def _fail_rekey(self):

        self._state = RekeyState.FAILED

        self._private_key = None

        self._result = None

        self._statistics["failed_rekeys"] += 1

    # ========================================================
    # STATUS
    # ========================================================

    def get_state(self) -> RekeyState:

        return self._state

    def get_statistics(self) -> Dict[str, int]:

        with self._lock:
            return dict(self._statistics)

    def get_status(self) -> Dict[str, Any]:

        return {
            "session_id": self.session_id,
            "local_identity": self.local_identity,
            "peer_identity": self.peer_identity,
            "key_generation": self.current_generation,
            "state": self._state.value,
            "statistics": self.get_statistics(),
        }
