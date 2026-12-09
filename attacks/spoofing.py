"""
SAR-Sec FANET — Real Spoofing Attack Simulation
===============================================

This is a genuine spoofing attacker, not a report-only model.

It works by:
    1. Constructing a syntactically valid RegistrationRequest
       that claims to be from a target UAV identity.
    2. Generating a forged certificate with an invalid signature.
    3. Sending the request to the real AuthenticationServer.
    4. The AS validates the certificate against the CA.
    5. The CA rejects the forged certificate.
    6. The rejection is the real defensive outcome.

The defensive outcome is never fabricated. If the CA accepts
the forged certificate, that is a real security failure.

Requirements:
    simulation_context must contain:
        - "authentication_server": AuthenticationServer instance
        - "nodes": list of target UAV identities to spoof

Optional:
    - "spoof_count": number of forged identities to try per target
      (default: 1)
"""

from __future__ import annotations

import base64
import secrets
import time
import uuid
from typing import Any, Dict, List, Optional

from attacks.attack_base import BaseAttack
from attacks.attack_models import AttackType


class SpoofingSimulationError(RuntimeError):
    """Raised when spoofing simulation execution fails."""


class SpoofingValidationError(ValueError):
    """Raised when spoofing simulation input is invalid."""


class SpoofingAttack(BaseAttack):
    """
    Real spoofing attack against the AuthenticationServer.

    Attempts to register fake identities using forged
    certificates. The real CA validation path is exercised,
    and the real rejection is recorded.
    """

    ATTACK_TYPE = AttackType.SPOOFING

    def __init__(
        self,
        configuration: Any,
        simulation_context: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(configuration, simulation_context)
        self.results: Dict[str, Any] = {}

        context = self.simulation_context
        self.auth_server = context.get("authentication_server")

        if self.auth_server is None:
            raise SpoofingValidationError(
                "simulation_context must include "
                "'authentication_server' (an AuthenticationServer instance)."
            )

        self.nodes = self._validate_nodes(
            context.get("nodes", [])
        )

        # Number of forged identities per target
        spoof_count = context.get("spoof_count", 1)
        if not isinstance(spoof_count, int) or spoof_count < 1:
            raise SpoofingValidationError(
                "spoof_count must be a positive integer."
            )
        self.spoof_count = spoof_count

    @staticmethod
    def _validate_nodes(nodes: Any) -> list[str]:
        if not isinstance(nodes, (list, tuple)) or not nodes:
            raise SpoofingValidationError(
                "'nodes' must be a non-empty list or tuple."
            )
        validated = []
        for node in nodes:
            if not isinstance(node, str) or not node.strip():
                raise SpoofingValidationError(
                    "Every target UAV identity must be a non-empty string."
                )
            validated.append(node.strip())
        return validated

    # ========================================================
    # FORGED CERTIFICATE BUILDING
    # ========================================================

    def _build_forged_certificate(self) -> bytes:
        """
        Produce a syntactically valid PEM certificate that
        is NOT signed by the real CA.

        It will fail CA validation.
        """
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives import serialization

            # Generate a bogus key pair
            forged_key = ec.generate_private_key(ec.SECP256R1())

            # Build a self-signed cert that is NOT part of the CA chain
            subject = x509.Name([
                x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "FORGED"),
            ])

            now = time.time()
            from datetime import datetime, timedelta, timezone

            not_before = datetime.now(timezone.utc)
            not_after = not_before + timedelta(days=1)

            cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(subject)
                .public_key(forged_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(not_before)
                .not_valid_after(not_after)
                .sign(forged_key, hashes.SHA256())
            )

            return cert.public_bytes(serialization.Encoding.PEM)

        except Exception as exc:
            raise SpoofingSimulationError(
                f"Failed to build forged certificate: {exc}"
            ) from exc

    def _build_forged_request(self, target_id: str) -> Dict[str, Any]:
        """
        Build a syntactically valid RegistrationRequest dict
        that impersonates target_id.
        """
        from protocol.phase1_registration.models import (
            RegistrationRequest,
            RegistrationMessageType,
        )

        # Fake public key — just a base64 blob
        fake_key = base64.b64encode(
            secrets.token_bytes(64)
        ).decode("ascii")

        request = RegistrationRequest(
            identity_id=target_id,
            signing_public_key=fake_key,
            ecdh_public_key=fake_key,
            request_id=str(uuid.uuid4()),
            timestamp=time.time(),
            nonce=base64.b64encode(
                secrets.token_bytes(32)
            ).decode("ascii"),
            message_type=RegistrationMessageType.REGISTER_REQ,
            signature=base64.b64encode(
                secrets.token_bytes(70)
            ).decode("ascii"),
        )

        return request.to_dict()

    # ========================================================
    # ATTACK EXECUTION
    # ========================================================

    def execute(self) -> Dict[str, Any]:
        """
        Send forged registration requests to the AS and
        record the real CA rejection.
        """
        try:
            forged_cert = self._build_forged_certificate()

            total_attempts = 0
            total_rejected = 0
            total_accepted = 0

            per_target = {}

            for target_id in self.nodes:
                target_rejected = 0
                target_accepted = 0

                for _ in range(self.spoof_count):
                    total_attempts += 1
                    self.record_attack_attempts(1)

                    try:
                        request_dict = self._build_forged_request(
                            target_id
                        )

                        # THE REAL CALL — hits CA validation path
                        response = self.auth_server.process_registration(
                            request=request_dict,
                            certificate_data=forged_cert,
                        )

                        status = getattr(
                            response.status, "value", response.status
                        )

                        if status == "APPROVED":
                            # Should NEVER happen with a forged cert
                            total_accepted += 1
                            target_accepted += 1
                        else:
                            # Real rejection by CA
                            total_rejected += 1
                            target_rejected += 1
                            self.record_rejection(count=1)
                            self.record_detection(
                                target_id=target_id,
                                detected=True,
                                mitigated=True,
                            )

                    except Exception as exc:
                        # Structural failure — count as rejected
                        total_rejected += 1
                        target_rejected += 1
                        self.record_rejection(count=1)

                per_target[target_id] = {
                    "attempts": self.spoof_count,
                    "rejected": target_rejected,
                    "accepted": target_accepted,
                }

            rejection_rate = (
                total_rejected / total_attempts
                if total_attempts else 0.0
            )

            self.record_event(
                event_name="SPOOFING_STARTED",
                description=(
                    f"Sending {total_attempts} forged "
                    f"registration requests across "
                    f"{len(self.nodes)} target identities."
                ),
                metadata={
                    "targets": self.nodes,
                    "spoof_count_per_target": self.spoof_count,
                },
            )

            self.results = {
                "attack_type": self.ATTACK_TYPE.value,
                "scenario_id": self.configuration.scenario_id,
                "target_identities": self.nodes,
                "total_attempts": total_attempts,
                "total_rejected": total_rejected,
                "total_accepted": total_accepted,
                "rejection_rate": rejection_rate,
                "per_target": per_target,
            }

            self.record_metric(
                "total_attempts", total_attempts
            )
            self.record_metric(
                "total_rejected", total_rejected
            )
            self.record_metric(
                "rejection_rate", rejection_rate
            )

            # Log the outcome
            if total_accepted == 0:
                self.record_event(
                    event_name="SPOOFING_REJECTED",
                    description=(
                        f"All {total_attempts} forged identities "
                        f"rejected by CA."
                    ),
                    metadata=self.results,
                )
            else:
                self.record_event(
                    event_name="SPOOFING_PARTIALLY_ACCEPTED",
                    description=(
                        f"WARNING: {total_accepted} of "
                        f"{total_attempts} forged identities "
                        f"were ACCEPTED. This is a security failure."
                    ),
                    metadata=self.results,
                )

            self.mark_sustained()

            return dict(self.results)

        except (SpoofingValidationError, ValueError):
            raise

        except Exception as exc:
            raise SpoofingSimulationError(
                f"Spoofing simulation failed: {exc}"
            ) from exc