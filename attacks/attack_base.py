"""
SAR-Sec FANET - Base Attack Simulation
=====================================

Abstract foundation for controlled, offline attack simulations.

Supported scenarios:
- Jamming
- Spoofing
- Replay
- Denial of Service (DoS)

Responsibilities:
- Attack lifecycle management
- Synthetic attack execution
- Attack event recording
- Metric collection
- Structured result generation

Important:
Successful execution of an attack model does not imply
successful compromise, detection, or mitigation.

Actual defensive outcomes must come from SAR-Sec
security components.
"""

from __future__ import annotations

import math
import threading
import time
import uuid

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional

from attacks.attack_models import (
    AttackConfiguration,
    AttackEvent,
    AttackResult,
    AttackType,
    AttackStatus,
    AttackSeverity,
    DetectionStatus,
    AttackValidationError,
)


# ============================================================
# EXCEPTIONS
# ============================================================

class BaseAttackError(Exception):
    """Base exception for attack simulation operations."""


class AttackInitializationError(BaseAttackError):
    """Raised when attack initialization fails."""


class AttackLifecycleError(BaseAttackError):
    """Raised when an invalid lifecycle transition occurs."""


class AttackExecutionError(BaseAttackError):
    """Raised when attack execution fails."""


# ============================================================
# BASE ATTACK
# ============================================================

class BaseAttack(ABC):
    """
    Abstract attack simulation class.

    Lifecycle:

        IDLE
          |
        RAMPING
          |
        SUSTAINED
          |
        MITIGATING (optional)
          |
        RECOVERED (optional)
          |
        COMPLETED

    FAILED is a terminal error state.

    COMPLETED means the attack simulation finished.

    RECOVERED must not be interpreted as proof that
    SAR-Sec mitigated the attack.
    """

    ATTACK_TYPE: Optional[AttackType] = None

    VALID_TRANSITIONS = {
        AttackStatus.IDLE: {
            AttackStatus.RAMPING,
            AttackStatus.FAILED,
        },

        AttackStatus.RAMPING: {
            AttackStatus.SUSTAINED,
            AttackStatus.MITIGATING,
            AttackStatus.RECOVERED,
            AttackStatus.COMPLETED,
            AttackStatus.FAILED,
        },

        AttackStatus.SUSTAINED: {
            AttackStatus.MITIGATING,
            AttackStatus.RECOVERED,
            AttackStatus.COMPLETED,
            AttackStatus.FAILED,
        },

        AttackStatus.MITIGATING: {
            AttackStatus.RECOVERED,
            AttackStatus.COMPLETED,
            AttackStatus.FAILED,
        },

        AttackStatus.RECOVERED: {
            AttackStatus.COMPLETED,
            AttackStatus.FAILED,
        },

        AttackStatus.COMPLETED: set(),
        AttackStatus.FAILED: set(),
    }

    def __init__(
        self,
        configuration: AttackConfiguration,
        simulation_context: Optional[Dict[str, Any]] = None,
    ) -> None:

        if not isinstance(
            configuration,
            AttackConfiguration,
        ):
            raise AttackInitializationError(
                "A valid AttackConfiguration is required."
            )

        if (
            self.ATTACK_TYPE is not None
            and configuration.attack_type != self.ATTACK_TYPE
        ):
            raise AttackInitializationError(
                f"Expected {self.ATTACK_TYPE.value}, "
                f"received {configuration.attack_type.value}."
            )

        if not configuration.enabled:
            raise AttackInitializationError(
                "Cannot initialize a disabled attack."
            )

        if (
            simulation_context is not None
            and not isinstance(simulation_context, dict)
        ):
            raise AttackInitializationError(
                "simulation_context must be a dictionary."
            )

        self.configuration = configuration

        self.simulation_context = dict(
            simulation_context or {}
        )

        self.attack_id = str(uuid.uuid4())

        self.status = AttackStatus.IDLE

        # Wall-clock timestamps for execution diagnostics.
        self.created_at = time.time()
        self.started_at: Optional[float] = None
        self.completed_at: Optional[float] = None

        # Simulation timestamps are separate.
        self.simulation_start_seconds: Optional[float] = None
        self.simulation_end_seconds: Optional[float] = None

        self._events: List[AttackEvent] = []
        self._metrics: Dict[str, Any] = {}

        self._affected_nodes = set()

        # Actual defensive outcomes.
        self._detected_events = 0
        self._mitigated_events = 0
        self._rejected_attempts = 0
        self._attack_attempts: Optional[int] = None

        self._detection_status = DetectionStatus.NOT_DETECTED

        self._execution_lock = threading.RLock()

        self._failure_reason: Optional[str] = None

        # True only when execute() completes successfully.
        self._success = False

        # True only when defensive evidence has been supplied.
        self._protocol_outcome_recorded = False

    # ========================================================
    # ABSTRACT INTERFACE
    # ========================================================

    @abstractmethod
    def execute(self) -> Dict[str, Any]:
        """
        Execute scenario-specific synthetic attack behaviour.

        Subclasses must return a dictionary.

        This method must not fabricate SAR-Sec detection
        or mitigation results.
        """
        raise NotImplementedError

    # ========================================================
    # SIMULATION TIME
    # ========================================================

    def _current_simulation_time(self) -> Optional[float]:
        """
        Read simulated time from the supplied context, if present.
        """

        value = self.simulation_context.get(
            "current_time_seconds"
        )

        if value is None:
            return None

        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value < 0
        ):
            raise AttackValidationError(
                "Invalid current_time_seconds."
            )

        return float(value)

    # ========================================================
    # LIFECYCLE
    # ========================================================

    def transition_to(
        self,
        new_status: AttackStatus,
    ) -> None:

        if not isinstance(new_status, AttackStatus):
            raise AttackLifecycleError(
                "Invalid attack lifecycle status."
            )

        with self._execution_lock:

            allowed = self.VALID_TRANSITIONS.get(
                self.status,
                set(),
            )

            if new_status not in allowed:
                raise AttackLifecycleError(
                    f"Invalid transition: "
                    f"{self.status.value} -> {new_status.value}"
                )

            self.status = new_status

            self.record_event(
                event_name=f"STATUS_{new_status.value}",
                description=(
                    f"Attack lifecycle changed to "
                    f"{new_status.value}."
                ),
            )

    def start(self) -> None:

        with self._execution_lock:

            if self.started_at is not None:
                raise AttackLifecycleError(
                    "Attack has already started."
                )

            self.started_at = time.time()

            self.simulation_start_seconds = (
                self._current_simulation_time()
            )

            self.transition_to(
                AttackStatus.RAMPING
            )

    def mark_sustained(self) -> None:

        self.transition_to(
            AttackStatus.SUSTAINED
        )

    def begin_mitigation(self) -> None:
        """
        Record entry into a mitigation phase.

        This does not itself increment mitigation counters.
        """

        self.transition_to(
            AttackStatus.MITIGATING
        )

    def recover(self) -> None:
        """
        Mark attack lifecycle recovery.

        Recovery is not proof of successful SAR-Sec mitigation.
        """

        self.transition_to(
            AttackStatus.RECOVERED
        )

    def complete(self) -> None:
        """
        Complete a successfully executed attack model.

        Recovery is optional.
        """

        with self._execution_lock:

            if self.status in (
                AttackStatus.COMPLETED,
                AttackStatus.FAILED,
            ):
                raise AttackLifecycleError(
                    "Attack is already in a terminal state."
                )

            self.completed_at = time.time()

            self.simulation_end_seconds = (
                self._current_simulation_time()
            )

            self.transition_to(
                AttackStatus.COMPLETED
            )

    def fail(self, reason: str) -> None:

        if not isinstance(reason, str) or not reason.strip():
            raise AttackLifecycleError(
                "Failure reason is required."
            )

        with self._execution_lock:

            if self.status in (
                AttackStatus.FAILED,
                AttackStatus.COMPLETED,
            ):
                raise AttackLifecycleError(
                    "Cannot change a terminal attack state."
                )

            self._failure_reason = reason

            self.completed_at = time.time()

            self.simulation_end_seconds = (
                self._current_simulation_time()
            )

            self.transition_to(
                AttackStatus.FAILED
            )

    # ========================================================
    # EVENT RECORDING
    # ========================================================

    def record_event(
        self,
        event_name: str,
        description: str = "",
        source_id: Optional[str] = None,
        target_id: Optional[str] = None,
        severity: Optional[AttackSeverity] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> AttackEvent:

        if (
            not isinstance(event_name, str)
            or not event_name.strip()
        ):
            raise AttackValidationError(
                "Event name is required."
            )

        if metadata is not None and not isinstance(
            metadata,
            dict,
        ):
            raise AttackValidationError(
                "metadata must be a dictionary."
            )

        event = AttackEvent(
            attack_type=self.configuration.attack_type,
            scenario_id=self.configuration.scenario_id,
            event_name=event_name,
            source_id=source_id,
            target_id=target_id,
            severity=(
                severity or self.configuration.severity
            ),
            status=self.status,
            description=description,
            metadata=dict(metadata or {}),
            simulation_time_seconds=(
                self._current_simulation_time()
            ),
        )

        with self._execution_lock:
            self._events.append(event)

        return event

    def get_events(self) -> List[AttackEvent]:

        with self._execution_lock:
            return list(self._events)

    # ========================================================
    # ATTACK ATTEMPTS
    # ========================================================

    def record_attack_attempts(
        self,
        count: int,
    ) -> None:
        """
        Record the number of actual synthetic attack attempts.

        This must come from the executed attack model.
        """

        if (
            isinstance(count, bool)
            or not isinstance(count, int)
            or count < 0
        ):
            raise AttackValidationError(
                "Attack attempt count must be non-negative."
            )

        with self._execution_lock:

            if self._attack_attempts is None:
                self._attack_attempts = 0

            self._attack_attempts += count

    # ========================================================
    # DEFENSIVE OUTCOMES
    # ========================================================

    def record_detection(
        self,
        target_id: str,
        detected: bool = True,
        mitigated: bool = False,
    ) -> None:
        """
        Record a defensive outcome supplied by a security component.

        Do not call this merely because the attack model ran.
        """

        if not isinstance(target_id, str) or not target_id.strip():
            raise AttackValidationError(
                "Target ID is required."
            )

        if not isinstance(detected, bool):
            raise AttackValidationError(
                "detected must be boolean."
            )

        if not isinstance(mitigated, bool):
            raise AttackValidationError(
                "mitigated must be boolean."
            )

        if mitigated and not detected:
            raise AttackValidationError(
                "Mitigation cannot occur without detection."
            )

        with self._execution_lock:

            self._protocol_outcome_recorded = True

            self._affected_nodes.add(target_id)

            if detected:
                self._detected_events += 1

            if mitigated:
                self._mitigated_events += 1

            if self._mitigated_events > 0:
                self._detection_status = (
                    DetectionStatus.MITIGATED
                )

            elif self._detected_events > 0:
                self._detection_status = (
                    DetectionStatus.DETECTED
                )

            self.record_event(
                event_name="DEFENSIVE_OUTCOME",
                description=(
                    "Verified defensive outcome recorded."
                ),
                target_id=target_id,
                metadata={
                    "detected": detected,
                    "mitigated": mitigated,
                },
            )

    def record_rejection(
        self,
        count: int = 1,
    ) -> None:
        """
        Record rejected malicious attempts reported by
        the actual defensive component.
        """

        if (
            isinstance(count, bool)
            or not isinstance(count, int)
            or count < 0
        ):
            raise AttackValidationError(
                "Rejected count must be non-negative."
            )

        with self._execution_lock:

            self._rejected_attempts += count

            self._protocol_outcome_recorded = True

    # ========================================================
    # METRICS
    # ========================================================

    def record_metric(
        self,
        name: str,
        value: Any,
    ) -> None:

        if not isinstance(name, str) or not name.strip():
            raise AttackValidationError(
                "Metric name is required."
            )

        with self._execution_lock:
            self._metrics[name] = value

    def get_metrics(self) -> Dict[str, Any]:

        with self._execution_lock:
            return dict(self._metrics)

    # ========================================================
    # EXECUTION
    # ========================================================

    def run(self) -> Dict[str, Any]:
        """
        Execute the synthetic attack model once.

        Model execution and defensive outcomes remain separate.
        """

        with self._execution_lock:

            if self.status != AttackStatus.IDLE:
                raise AttackLifecycleError(
                    "Scenario can only run once."
                )

            try:

                self.start()

                execution_output = self.execute()

                if not isinstance(execution_output, dict):
                    raise AttackExecutionError(
                        "execute() must return a dictionary."
                    )

                # The model completed its execution.
                # Do not automatically call recover().
                if self.status not in (
                    AttackStatus.COMPLETED,
                    AttackStatus.FAILED,
                ):
                    self.complete()

                self._success = (
                    self.status == AttackStatus.COMPLETED
                )

                return {
                    "attack_id": self.attack_id,
                    "scenario_id":
                        self.configuration.scenario_id,
                    "attack_type":
                        self.configuration.attack_type.value,
                    "status": self.status.value,
                    "success": self._success,
                    "execution_output": execution_output,
                    "metrics": self.get_metrics(),
                    "event_count": len(self._events),
                    "protocol_outcome_recorded":
                        self._protocol_outcome_recorded,
                }

            except Exception as exc:

                if self.status not in (
                    AttackStatus.FAILED,
                    AttackStatus.COMPLETED,
                ):
                    self.fail(str(exc))

                raise AttackExecutionError(
                    f"Scenario "
                    f"{self.configuration.scenario_id} "
                    f"failed: {exc}"
                ) from exc

    # ========================================================
    # RESULT
    # ========================================================

    def get_result(self) -> AttackResult:

        with self._execution_lock:

            if (
                self.started_at is None
                or self.completed_at is None
            ):
                raise AttackLifecycleError(
                    "Cannot generate result before execution ends."
                )

            metrics = dict(self._metrics)

            return AttackResult(
                scenario_id=self.configuration.scenario_id,
                attack_type=self.configuration.attack_type,
                success=self._success,
                started_at=self.started_at,
                completed_at=self.completed_at,
                status=self.status,
                detection_status=self._detection_status,
                affected_nodes=len(self._affected_nodes),
                detected_events=self._detected_events,
                mitigated_events=self._mitigated_events,
                recovery_time_seconds=metrics.get(
                    "recovery_time_seconds",
                    0.0,
                ),
                packet_loss_ratio=metrics.get(
                    "packet_loss_ratio",
                    0.0,
                ),
                computational_overhead_ms=metrics.get(
                    "computational_overhead_ms"
                ),
                communication_overhead_bytes=metrics.get(
                    "communication_overhead_bytes"
                ),
                energy_consumption_joules=metrics.get(
                    "energy_consumption_joules"
                ),
                attack_attempts=self._attack_attempts,
                rejected_attempts=(
                    self._rejected_attempts
                    if self._protocol_outcome_recorded
                    else None
                ),
                simulation_start_seconds=(
                    self.simulation_start_seconds
                ),
                simulation_end_seconds=(
                    self.simulation_end_seconds
                ),
                metadata={
                    "attack_id": self.attack_id,
                    "severity":
                        self.configuration.severity.value,
                    "failure_reason": self._failure_reason,
                    "metrics": metrics,
                    "protocol_outcome_recorded":
                        self._protocol_outcome_recorded,
                },
            )

    # ========================================================
    # STATUS
    # ========================================================
    def get_status(self) -> Dict[str, Any]:
        with self._execution_lock:
            return {
                "attack_id": self.attack_id,
                "scenario_id": self.configuration.scenario_id,
                "attack_type": self.configuration.attack_type.value,
                "status": self.status.value,
                "created_at": self.created_at,
                "started_at": self.started_at,
                "completed_at": self.completed_at,
                "success": self._success,
                "failure_reason": self._failure_reason,
                "event_count": len(self._events),
                "affected_nodes": len(self._affected_nodes),
                "attack_attempts": self._attack_attempts,
                "detected_events": self._detected_events,
                "mitigated_events": self._mitigated_events,
                "rejected_attempts": self._rejected_attempts,
                "protocol_outcome_recorded": self._protocol_outcome_recorded,
            }
# ============================================================
# END OF MODULE
# ============================================================