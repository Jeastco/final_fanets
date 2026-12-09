"""
SAR-Sec FANET - Attack Simulation Models
========================================

Shared data models for controlled, offline attack simulations.

Supported attacks:
    1. Jamming
    2. Spoofing
    3. Replay
    4. Denial of Service (DoS)

These models do not generate real network traffic.

Important:
Successful attack-model execution does not imply that
SAR-Sec was compromised or that an attack was mitigated.
"""

from __future__ import annotations

import math
import time
import uuid

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


# ============================================================
# ATTACK TYPES
# ============================================================

class AttackType(str, Enum):

    JAMMING = "JAMMING"
    SPOOFING = "SPOOFING"
    REPLAY = "REPLAY"
    DOS = "DOS"


# ============================================================
# ATTACK LIFECYCLE
# ============================================================

class AttackStatus(str, Enum):

    IDLE = "IDLE"
    RAMPING = "RAMPING"
    SUSTAINED = "SUSTAINED"
    MITIGATING = "MITIGATING"
    RECOVERED = "RECOVERED"
    FAILED = "FAILED"
    COMPLETED = "COMPLETED"


# ============================================================
# ATTACK SEVERITY
# ============================================================

class AttackSeverity(str, Enum):

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


# ============================================================
# DETECTION STATUS
# ============================================================

class DetectionStatus(str, Enum):

    NOT_DETECTED = "NOT_DETECTED"
    DETECTED = "DETECTED"
    MITIGATION_TRIGGERED = "MITIGATION_TRIGGERED"
    MITIGATED = "MITIGATED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


# ============================================================
# EXCEPTIONS
# ============================================================

class AttackModelError(Exception):
    """Base exception for attack-model operations."""


class AttackValidationError(AttackModelError):
    """Raised when attack-model data is invalid."""


# ============================================================
# VALIDATION HELPERS
# ============================================================

def _finite_number(
    value: float,
    name: str,
    *,
    minimum: float = 0.0,
) -> float:

    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < minimum
    ):
        raise AttackValidationError(
            f"{name} must be a finite number >= {minimum}."
        )

    return float(value)


def _non_negative_integer(
    value: int,
    name: str,
) -> int:

    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < 0
    ):
        raise AttackValidationError(
            f"{name} must be a non-negative integer."
        )

    return value


# ============================================================
# ATTACK CONFIGURATION
# ============================================================

@dataclass(frozen=True)
class AttackConfiguration:
    """
    Configuration for one synthetic attack scenario.

    This contains simulation parameters, not instructions
    for attacking operational systems.
    """

    attack_type: AttackType
    scenario_id: str

    severity: AttackSeverity = AttackSeverity.MEDIUM

    duration_seconds: float = 60.0
    target_count: int = 1

    enabled: bool = True

    parameters: Dict[str, Any] = field(
        default_factory=dict
    )

    def __post_init__(self) -> None:

        if not isinstance(self.attack_type, AttackType):
            raise AttackValidationError(
                "attack_type must be an AttackType."
            )

        if (
            not isinstance(self.scenario_id, str)
            or not self.scenario_id.strip()
        ):
            raise AttackValidationError(
                "scenario_id is required."
            )

        if not isinstance(self.severity, AttackSeverity):
            raise AttackValidationError(
                "severity must be an AttackSeverity."
            )

        _finite_number(
            self.duration_seconds,
            "duration_seconds",
            minimum=0.000001,
        )

        if (
            isinstance(self.target_count, bool)
            or not isinstance(self.target_count, int)
            or self.target_count < 1
        ):
            raise AttackValidationError(
                "target_count must be a positive integer."
            )

        if not isinstance(self.enabled, bool):
            raise AttackValidationError(
                "enabled must be boolean."
            )

        if not isinstance(self.parameters, dict):
            raise AttackValidationError(
                "parameters must be a dictionary."
            )


# ============================================================
# ATTACK EVENT
# ============================================================

@dataclass
class AttackEvent:
    """
    One event generated during a synthetic attack.

    timestamp:
        Wall-clock event timestamp.

    simulation_time_seconds:
        Optional timestamp within the simulated mission.
    """

    attack_type: AttackType
    scenario_id: str
    event_name: str

    timestamp: float = field(
        default_factory=time.time
    )

    event_id: str = field(
        default_factory=lambda: str(uuid.uuid4())
    )

    source_id: Optional[str] = None
    target_id: Optional[str] = None

    severity: AttackSeverity = AttackSeverity.MEDIUM
    status: AttackStatus = AttackStatus.IDLE

    description: str = ""

    metadata: Dict[str, Any] = field(
        default_factory=dict
    )

    simulation_time_seconds: Optional[float] = None

    def __post_init__(self) -> None:

        if not isinstance(self.attack_type, AttackType):
            raise AttackValidationError(
                "Invalid attack type."
            )

        if (
            not isinstance(self.scenario_id, str)
            or not self.scenario_id.strip()
        ):
            raise AttackValidationError(
                "scenario_id is required."
            )

        if (
            not isinstance(self.event_name, str)
            or not self.event_name.strip()
        ):
            raise AttackValidationError(
                "event_name is required."
            )

        if not isinstance(self.severity, AttackSeverity):
            raise AttackValidationError(
                "Invalid severity."
            )

        if not isinstance(self.status, AttackStatus):
            raise AttackValidationError(
                "Invalid attack status."
            )

        _finite_number(
            self.timestamp,
            "timestamp",
        )

        if self.simulation_time_seconds is not None:
            _finite_number(
                self.simulation_time_seconds,
                "simulation_time_seconds",
            )

        if not isinstance(self.metadata, dict):
            raise AttackValidationError(
                "metadata must be a dictionary."
            )

    def to_dict(self) -> Dict[str, Any]:

        return {
            "event_id": self.event_id,
            "attack_type": self.attack_type.value,
            "scenario_id": self.scenario_id,
            "event_name": self.event_name,
            "timestamp": self.timestamp,
            "simulation_time_seconds":
                self.simulation_time_seconds,
            "source_id": self.source_id,
            "target_id": self.target_id,
            "severity": self.severity.value,
            "status": self.status.value,
            "description": self.description,
            "metadata": dict(self.metadata),
        }


# ============================================================
# ATTACK RESULT
# ============================================================

@dataclass
class AttackResult:
    """
    Result of one synthetic attack execution.

    success:
        Indicates whether the attack model executed successfully.

    It does NOT indicate successful compromise of SAR-Sec.

    Detection and mitigation counters must be supplied by
    the actual defensive evaluation.
    """

    scenario_id: str
    attack_type: AttackType

    success: bool

    started_at: float
    completed_at: float

    status: AttackStatus

    detection_status: DetectionStatus = (
        DetectionStatus.NOT_DETECTED
    )

    affected_nodes: int = 0

    detected_events: int = 0
    mitigated_events: int = 0

    recovery_time_seconds: float = 0.0
    packet_loss_ratio: float = 0.0

    computational_overhead_ms: Optional[float] = None
    communication_overhead_bytes: Optional[int] = None
    energy_consumption_joules: Optional[float] = None

    metadata: Dict[str, Any] = field(
        default_factory=dict
    )

    result_id: str = field(
        default_factory=lambda: str(uuid.uuid4())
    )

    # Actual defensive observations, when available.
    attack_attempts: Optional[int] = None
    rejected_attempts: Optional[int] = None

    simulation_start_seconds: Optional[float] = None
    simulation_end_seconds: Optional[float] = None

    def __post_init__(self) -> None:

        if (
            not isinstance(self.scenario_id, str)
            or not self.scenario_id.strip()
        ):
            raise AttackValidationError(
                "scenario_id is required."
            )

        if not isinstance(self.attack_type, AttackType):
            raise AttackValidationError(
                "Invalid attack type."
            )

        if not isinstance(self.success, bool):
            raise AttackValidationError(
                "success must be boolean."
            )

        if not isinstance(self.status, AttackStatus):
            raise AttackValidationError(
                "Invalid attack status."
            )

        if not isinstance(
            self.detection_status,
            DetectionStatus,
        ):
            raise AttackValidationError(
                "Invalid detection status."
            )

        _finite_number(
            self.started_at,
            "started_at",
        )

        _finite_number(
            self.completed_at,
            "completed_at",
        )

        if self.completed_at < self.started_at:
            raise AttackValidationError(
                "completed_at cannot precede started_at."
            )

        for name in (
            "affected_nodes",
            "detected_events",
            "mitigated_events",
        ):
            _non_negative_integer(
                getattr(self, name),
                name,
            )

        if self.mitigated_events > self.detected_events:
            raise AttackValidationError(
                "Mitigated events cannot exceed detected events."
            )

        _finite_number(
            self.recovery_time_seconds,
            "recovery_time_seconds",
        )

        loss = _finite_number(
            self.packet_loss_ratio,
            "packet_loss_ratio",
        )

        if loss > 1:
            raise AttackValidationError(
                "packet_loss_ratio must be between 0 and 1."
            )

        for name in (
            "computational_overhead_ms",
            "energy_consumption_joules",
        ):
            value = getattr(self, name)

            if value is not None:
                _finite_number(value, name)

        if self.communication_overhead_bytes is not None:
            _non_negative_integer(
                self.communication_overhead_bytes,
                "communication_overhead_bytes",
            )

        if self.attack_attempts is not None:
            _non_negative_integer(
                self.attack_attempts,
                "attack_attempts",
            )

        if self.rejected_attempts is not None:
            _non_negative_integer(
                self.rejected_attempts,
                "rejected_attempts",
            )

        if (
            self.attack_attempts is not None
            and self.rejected_attempts is not None
            and self.rejected_attempts > self.attack_attempts
        ):
            raise AttackValidationError(
                "Rejected attempts cannot exceed total attempts."
            )

        for name in (
            "simulation_start_seconds",
            "simulation_end_seconds",
        ):
            value = getattr(self, name)

            if value is not None:
                _finite_number(value, name)

        if (
            self.simulation_start_seconds is not None
            and self.simulation_end_seconds is not None
            and self.simulation_end_seconds
            < self.simulation_start_seconds
        ):
            raise AttackValidationError(
                "Simulation end cannot precede start."
            )

        if not isinstance(self.metadata, dict):
            raise AttackValidationError(
                "metadata must be a dictionary."
            )

    # ========================================================
    # DURATION
    # ========================================================

    @property
    def duration_seconds(self) -> float:
        """Wall-clock execution duration."""

        return self.completed_at - self.started_at

    @property
    def simulated_duration_seconds(self) -> Optional[float]:

        if (
            self.simulation_start_seconds is None
            or self.simulation_end_seconds is None
        ):
            return None

        return (
            self.simulation_end_seconds
            - self.simulation_start_seconds
        )

    # ========================================================
    # DETECTION RATE
    # ========================================================

    @property
    def detection_rate(self) -> Optional[float]:
        """
        Detection rate requires a known number of attack attempts.

        If attempts were not recorded, the rate remains unknown.
        """

        if self.attack_attempts is None:
            return None

        if self.attack_attempts == 0:
            return None

        return min(
            self.detected_events / self.attack_attempts,
            1.0,
        )

    # ========================================================
    # MITIGATION RATE
    # ========================================================

    @property
    def mitigation_rate(self) -> Optional[float]:

        if self.detected_events == 0:
            return None

        return (
            self.mitigated_events
            / self.detected_events
        )

    # ========================================================
    # REJECTION RATE
    # ========================================================

    @property
    def rejection_rate(self) -> Optional[float]:

        if (
            self.attack_attempts is None
            or self.rejected_attempts is None
            or self.attack_attempts == 0
        ):
            return None

        return (
            self.rejected_attempts
            / self.attack_attempts
        )

    # ========================================================
    # SERIALIZATION
    # ========================================================

    def to_dict(self) -> Dict[str, Any]:

        return {
            "result_id": self.result_id,
            "scenario_id": self.scenario_id,
            "attack_type": self.attack_type.value,
            "success": self.success,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "duration_seconds": self.duration_seconds,
            "simulation_start_seconds":
                self.simulation_start_seconds,
            "simulation_end_seconds":
                self.simulation_end_seconds,
            "simulated_duration_seconds":
                self.simulated_duration_seconds,
            "status": self.status.value,
            "detection_status":
                self.detection_status.value,
            "affected_nodes": self.affected_nodes,
            "attack_attempts": self.attack_attempts,
            "detected_events": self.detect

        }