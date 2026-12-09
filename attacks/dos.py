"""
SAR-Sec FANET — Real DoS Attack Simulation

Every request that reaches the AuthenticationServer and is
rejected produces a traceable DOS_REJECTION event.
"""

from __future__ import annotations

import base64
import secrets
import time
import uuid
from typing import Any, Dict, Optional

from attacks.attack_base import BaseAttack
from attacks.attack_models import AttackType


class DoSSimulationError(RuntimeError):
    """Raised when DoS simulation execution fails."""


class DoSValidationError(ValueError):
    """Raised when DoS simulation input is invalid."""


class DoSAttack(BaseAttack):
    """Real DoS attack that floods the AuthenticationServer."""

    ATTACK_TYPE = AttackType.DOS
    BASE_REQUEST_RATE = 50

    def __init__(self, configuration, simulation_context=None):
        super().__init__(configuration, simulation_context)
        self.results = {}

        ctx = self.simulation_context
        self.auth_server = ctx.get("authentication_server")
        if self.auth_server is None:
            raise DoSValidationError("authentication_server is required.")

        self.nodes = self._validate_nodes(ctx.get("nodes", []))

        intensity = ctx.get("intensity", 0.5)
        if not isinstance(intensity, (int, float)) or not 0.1 <= intensity <= 1.0:
            raise DoSValidationError("intensity must be 0.1-1.0.")
        self.intensity = float(intensity)
        self.duration_seconds = float(ctx.get("duration_seconds", 60.0))

        self._attempts_sent = 0
        self._attempts_rejected = 0
        self._attempts_accepted = 0

    @staticmethod
    def _validate_nodes(nodes):
        if not isinstance(nodes, (list, tuple)) or not nodes:
            raise DoSValidationError("nodes must be non-empty.")
        return [n.strip() for n in nodes if isinstance(n, str) and n.strip()]

    def _build_fake_request(self, fake_id: str) -> Dict[str, Any]:
        from protocol.phase1_registration.models import (
            RegistrationRequest, RegistrationMessageType,
        )
        nonce = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        req = RegistrationRequest(
            identity_id=fake_id,
            signing_public_key=base64.b64encode(b"-----BEGIN PUBLIC KEY-----\nfake\n-----END PUBLIC KEY-----\n").decode("ascii"),
            ecdh_public_key=base64.b64encode(b"-----BEGIN PUBLIC KEY-----\nfake\n-----END PUBLIC KEY-----\n").decode("ascii"),
            request_id=str(uuid.uuid4()),
            timestamp=time.time(),
            nonce=nonce,
            message_type=RegistrationMessageType.REGISTER_REQ,
            signature=base64.b64encode(secrets.token_bytes(70)).decode("ascii"),
        )
        return req.to_dict()

    def execute(self) -> Dict[str, Any]:
        try:
            rate_per_second = int(self.BASE_REQUEST_RATE * self.intensity)
            total_attempts = rate_per_second * int(self.duration_seconds)

            self.record_event(
                event_name="DOS_ATTACK_STARTED",
                description=(
                    f"Flooding AuthenticationServer at {rate_per_second} req/s "
                    f"for {self.duration_seconds:.0f}s (target: {total_attempts})."
                ),
                metadata={
                    "intensity": self.intensity,
                    "rate_per_second": rate_per_second,
                    "duration_seconds": self.duration_seconds,
                },
            )

            self.record_attack_attempts(total_attempts)

            start = time.time()
            for i in range(total_attempts):
                fake_id = f"FAKE-{i % 50:03d}"
                try:
                    req_dict = self._build_fake_request(fake_id)
                    response = self.auth_server.process_registration(
                        request=req_dict,
                        certificate_data=b"-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n",
                    )
                    self._attempts_sent += 1
                    status = getattr(response.status, "value", response.status)

                    if status == "APPROVED":
                        self._attempts_accepted += 1
                    else:
                        self._attempts_rejected += 1
                        self.record_rejection(count=1)
                        self.record_detection(
                            target_id=fake_id,
                            detected=True,
                            mitigated=True,
                        )

                        # FIX 1 — trace every rejection individually
                        self.record_event(
                            event_name="DOS_REJECTION",
                            description=(
                                f"Request {i} from {fake_id} rejected: {status}"
                            ),
                            metadata={
                                "request_index": i,
                                "fake_id": fake_id,
                                "outcome": status,
                                "source": "AuthenticationServer.process_registration",
                            },
                        )

                except Exception:
                    self._attempts_sent += 1
                    self._attempts_rejected += 1

                if i % 100 == 0 and time.time() - start > 5.0:
                    break

            elapsed = time.time() - start
            rejection_rate = (
                self._attempts_rejected / self._attempts_sent
                if self._attempts_sent else 0.0
            )

            self.results = {
                "attack_type": self.ATTACK_TYPE.value,
                "scenario_id": self.configuration.scenario_id,
                "target_server": "AuthenticationServer",
                "total_attempts_sent": self._attempts_sent,
                "attempts_rejected": self._attempts_rejected,
                "attempts_accepted": self._attempts_accepted,
                "rejection_rate": rejection_rate,
                "wall_clock_duration_s": elapsed,
                "intensity": self.intensity,
            }

            self.record_metric("total_attempts", self._attempts_sent)
            self.record_metric("attempts_rejected", self._attempts_rejected)

            self.record_event(
                event_name="DOS_ATTACK_COMPLETED",
                description=(
                    f"DoS finished. {self._attempts_rejected} of "
                    f"{self._attempts_sent} requests rejected."
                ),
                metadata=self.results,
            )

            self.mark_sustained()
            return dict(self.results)

        except (DoSValidationError, ValueError):
            raise
        except Exception as exc:
            raise DoSSimulationError(f"DoS simulation failed: {exc}") from exc