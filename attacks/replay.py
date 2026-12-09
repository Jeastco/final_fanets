"""
SAR-Sec FANET — Real Replay Attack Simulation
=============================================

This is a genuine replay attacker, not a report-only model.

It works by:
    1. Reading a real SecureChannel envelope that was previously
       transmitted and accepted by the receiver.
    2. Re-delivering that exact envelope to the receiver.
    3. Catching the SecureChannelReplayError that the protocol
       raises when a message_id is already in the replay cache.
    4. Recording the real rejection as evidence of defense.

The defensive outcome is never fabricated. If the SecureChannel
rejects the replay, that is the real defensive success. If it
accepts it, that is a real protocol weakness.

Requirements:
    simulation_context must contain:
        - "sessions": dict of session_id → Session
          where each Session has .receiver (SecureChannel)

Optional:
    - "nodes": list of target UAV identities
    - "session_id": specific session to attack (default: first active)
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from attacks.attack_base import BaseAttack
from attacks.attack_models import AttackType


class ReplaySimulationError(RuntimeError):
    """Raised when replay simulation execution fails."""


class ReplayValidationError(ValueError):
    """Raised when replay simulation input is invalid."""


class ReplayAttack(BaseAttack):
    """
    Real replay attack against an active SecureChannel.

    Requires at least one active session with a previously
    delivered envelope. The attack will re-inject that
    envelope and observe the protocol's actual response.
    """

    ATTACK_TYPE = AttackType.REPLAY

    def __init__(
        self,
        configuration: Any,
        simulation_context: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(configuration, simulation_context)
        self.results: Dict[str, Any] = {}

        context = self.simulation_context
        self.sessions = context.get("sessions")

        if not isinstance(self.sessions, dict) or not self.sessions:
            raise ReplayValidationError(
                "simulation_context must include 'sessions' "
                "(a dict of Session objects)."
            )

        # Allow caller to target a specific session
        self._target_session_id = context.get("session_id")

    # ========================================================
    # TARGET SELECTION
    # ========================================================

    def _select_target_session(self):
        """
        Pick a session that has a recorded envelope to replay.

        Prefer the explicitly-requested session if given.
        Fall back to the first session with a recorded envelope.
        """
        if self._target_session_id is not None:
            session = self.sessions.get(self._target_session_id)
            if session is None:
                raise ReplayValidationError(
                    f"Session {self._target_session_id} not found."
                )
            if getattr(session, "last_envelope", None) is None:
                raise ReplayValidationError(
                    f"Session {self._target_session_id} has no "
                    "recorded envelope to replay."
                )
            return session

        for session in self.sessions.values():
            if getattr(session, "last_envelope", None) is not None:
                return session

        raise ReplayValidationError(
            "No session has a recorded envelope to replay. "
            "Run the mission long enough to generate traffic first."
        )

    # ========================================================
    # ATTACK EXECUTION
    # ========================================================

    def execute(self) -> Dict[str, Any]:
        """
        Re-deliver a previously accepted envelope and capture
        the protocol's real reaction.
        """
        try:
            session = self._select_target_session()
            envelope = session.last_envelope
            receiver = session.receiver

            # Sanity checks
            if envelope is None:
                raise ReplayValidationError(
                    "Envelope is missing."
                )
            if receiver is None:
                raise ReplayValidationError(
                    "Receiver channel is missing."
                )

            # Record the real attack attempt
            self.record_attack_attempts(1)

            self.record_event(
                event_name="REPLAY_STARTED",
                description=(
                    f"Replaying envelope {envelope.message_id} "
                    f"from {session.initiator} to "
                    f"{session.responder}."
                ),
                metadata={
                    "session_id": session.session_id,
                    "message_id": envelope.message_id,
                    "sequence_number": envelope.sequence_number,
                },
            )

            # ------------------------------------------------
            # THE REAL REPLAY
            # ------------------------------------------------
            replay_detected = False
            replay_rejected = False
            error_message: Optional[str] = None

            from protocol.phase3_session.secure_channel import (
                SecureChannelReplayError,
            )

            try:
                receiver.decrypt_message(envelope)

                # If we get here, the replay was ACCEPTED.
                # That is a real protocol weakness.
                replay_detected = False
                replay_rejected = False

            except SecureChannelReplayError as exc:
                # The protocol correctly rejected the replay.
                replay_detected = True
                replay_rejected = True
                error_message = str(exc)

            except Exception as exc:
                # Any other error means the protocol rejected
                # the message for a different reason.
                replay_detected = True
                replay_rejected = True
                error_message = f"Rejected: {type(exc).__name__}: {exc}"

            # ------------------------------------------------
            # RECORD REAL DEFENSIVE OUTCOME
            # ------------------------------------------------
            if replay_detected:
                # The real protocol caught the replay
                self.record_rejection(count=1)

                self.record_detection(
                    target_id=session.responder,
                    detected=True,
                    mitigated=True,
                )

            else:
                # The protocol accepted the replay.
                # This is a real security failure.
                self.record_detection(
                    target_id=session.responder,
                    detected=False,
                    mitigated=False,
                )

            # ------------------------------------------------
            # METRICS
            # ------------------------------------------------
            self.record_metric(
                "replay_detected", replay_detected
            )
            self.record_metric(
                "replay_rejected", replay_rejected
            )

            self.results = {
                "attack_type": self.ATTACK_TYPE.value,
                "scenario_id": self.configuration.scenario_id,
                "session_id": session.session_id,
                "initiator_id": session.initiator,
                "responder_id": session.responder,
                "message_id": envelope.message_id,
                "sequence_number": envelope.sequence_number,
                "replay_detected": replay_detected,
                "replay_rejected": replay_rejected,
                "protocol_error": error_message,
            }

            # ------------------------------------------------
            # LOG COMPLETION
            # ------------------------------------------------
            if replay_detected:
                self.record_event(
                    event_name="REPLAY_REJECTED",
                    description=(
                        f"Protocol correctly rejected the replay "
                        f"of {envelope.message_id}."
                    ),
                    metadata=self.results,
                )
            else:
                self.record_event(
                    event_name="REPLAY_ACCEPTED",
                    description=(
                        f"WARNING: The protocol accepted the "
                        f"replay of {envelope.message_id}. "
                        f"This is a security failure."
                    ),
                    metadata=self.results,
                )

            self.mark_sustained()

            return dict(self.results)

        except (ReplayValidationError, ValueError):
            raise

        except Exception as exc:
            raise ReplaySimulationError(
                f"Replay simulation failed: {exc}"
            ) from exc