"""
SAR-Sec FANET - Simulation Context
==================================

Maintains isolated runtime state for one SAR-Sec simulation.

Responsibilities:
- Simulation lifecycle
- Simulated mission clock
- UAV state
- Network state
- Protocol state
- Attack state
- Metric observations
- Event logging
- Error logging
- Detection and mitigation tracking

One context belongs to one simulation run.

This module does not execute attacks, cryptographic operations,
or real network traffic.
"""

from __future__ import annotations

import copy
import math
import uuid

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from threading import RLock
from typing import Any, Dict, List, Optional, Set


# ============================================================
# EXCEPTIONS
# ============================================================

class SimulationContextError(RuntimeError):
    """Base exception for simulation context operations."""


class SimulationValidationError(ValueError):
    """Raised when simulation context data is invalid."""


# ============================================================
# SIMULATION STATUS
# ============================================================

class SimulationStatus(str, Enum):

    CREATED = "CREATED"
    INITIALIZED = "INITIALIZED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


# ============================================================
# SIMULATION EVENT
# ============================================================

@dataclass
class SimulationEvent:
    """Represents one event recorded during a simulation."""

    event_id: str
    event_type: str
    timestamp_seconds: float

    description: str = ""

    source_id: Optional[str] = None
    target_id: Optional[str] = None

    severity: str = "INFO"

    metadata: Dict[str, Any] = field(
        default_factory=dict
    )

    recorded_at: str = field(
        default_factory=lambda: datetime.now(
            timezone.utc
        ).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:

        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "timestamp_seconds": self.timestamp_seconds,
            "description": self.description,
            "source_id": self.source_id,
            "target_id": self.target_id,
            "severity": self.severity,
            "metadata": copy.deepcopy(self.metadata),
            "recorded_at": self.recorded_at,
        }


# ============================================================
# SIMULATION CONTEXT
# ============================================================

@dataclass
class SimulationContext:
    """
    Runtime state for one SAR-Sec simulation.

    Every independent experiment repetition must create
    a new SimulationContext.
    """

    scenario_id: str
    repetition: int
    uav_count: int

    security_enabled: bool = True

    simulation_id: str = field(
        default_factory=lambda: str(uuid.uuid4())
    )

    status: SimulationStatus = SimulationStatus.CREATED

    current_time_seconds: float = 0.0

    nodes: List[str] = field(default_factory=list)

    node_states: Dict[str, Dict[str, Any]] = field(
        default_factory=dict
    )

    network_state: Dict[str, Any] = field(
        default_factory=dict
    )

    protocol_state: Dict[str, Any] = field(
        default_factory=dict
    )

    attack_state: Dict[str, Any] = field(
        default_factory=dict
    )

    metrics: Dict[str, Any] = field(
        default_factory=dict
    )

    events: List[SimulationEvent] = field(
        default_factory=list
    )

    errors: List[Dict[str, Any]] = field(
        default_factory=list
    )

    detected_nodes: Set[str] = field(
        default_factory=set
    )

    mitigated_nodes: Set[str] = field(
        default_factory=set
    )

    metadata: Dict[str, Any] = field(
        default_factory=dict
    )

    _lock: RLock = field(
        default_factory=RLock,
        init=False,
        repr=False,
        compare=False,
    )

    # ========================================================
    # INITIAL VALIDATION
    # ========================================================

    def __post_init__(self) -> None:

        if (
            not isinstance(self.scenario_id, str)
            or not self.scenario_id.strip()
        ):
            raise SimulationValidationError(
                "scenario_id must be a non-empty string."
            )

        if (
            isinstance(self.repetition, bool)
            or not isinstance(self.repetition, int)
            or self.repetition < 0
        ):
            raise SimulationValidationError(
                "repetition must be a non-negative integer."
            )

        if (
            isinstance(self.uav_count, bool)
            or not isinstance(self.uav_count, int)
            or self.uav_count <= 0
        ):
            raise SimulationValidationError(
                "uav_count must be a positive integer."
            )

        if not isinstance(self.security_enabled, bool):
            raise SimulationValidationError(
                "security_enabled must be boolean."
            )

        if (
            not isinstance(self.simulation_id, str)
            or not self.simulation_id.strip()
        ):
            raise SimulationValidationError(
                "simulation_id must be a non-empty string."
            )

        if not isinstance(self.status, SimulationStatus):
            raise SimulationValidationError(
                "status must be a SimulationStatus."
            )

        self.current_time_seconds = self._validate_time(
            self.current_time_seconds,
            "current_time_seconds",
        )

        if self.current_time_seconds < 0:
            raise SimulationValidationError(
                "Initial simulation time cannot be negative."
            )

    # ========================================================
    # TIME VALIDATION
    # ========================================================

    @staticmethod
    def _validate_time(
        value: float,
        name: str,
    ) -> float:

        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
        ):
            raise SimulationValidationError(
                f"{name} must be a finite number."
            )

        return float(value)

    # ========================================================
    # INITIALIZE
    # ========================================================

    def initialize(self) -> None:
        """Initialize simulation state and UAV identities."""

        with self._lock:

            if self.status != SimulationStatus.CREATED:
                raise SimulationContextError(
                    "Only a newly created context can be initialized."
                )

            self.nodes = [
                f"UAV-{index + 1:03d}"
                for index in range(self.uav_count)
            ]

            self.node_states = {
                node: {
                    "registered": False,
                    "authenticated": False,
                    "ticket_valid": False,
                    "session_established": False,
                    "active": True,
                    "detected": False,
                    "mitigated": False,
                }
                for node in self.nodes
            }

            self.network_state = {
                "available": True,
                "baseline_delivery_ratio": 1.0,
                "current_delivery_ratio": 1.0,
                "packet_loss_ratio": 0.0,
                "communication_range_m": None,
            }

            self.protocol_state = {
                "registration_successes": 0,
                "authentication_successes": 0,
                "ticketing_successes": 0,
                "session_successes": 0,
                "rejected_messages": 0,
                "accepted_messages": 0,
            }

            self.attack_state = {
                "active_attack": None,
                "attack_events": 0,
                "detected_events": 0,
                "mitigated_events": 0,
            }

            self.metrics = {
                "computational_overhead_ms": [],
                "storage_overhead_bytes": [],
                "communication_overhead_bytes": [],
                "energy_consumption_joules": [],
            }

            self.detected_nodes.clear()
            self.mitigated_nodes.clear()
            self.events.clear()
            self.errors.clear()

            self.current_time_seconds = 0.0

            self.status = SimulationStatus.INITIALIZED

            self.record_event(
                event_type="SIMULATION_INITIALIZED",
                description="Simulation context initialized.",
                source_id="SimulationContext",
                metadata={
                    "uav_count": self.uav_count,
                    "security_enabled": self.security_enabled,
                },
            )

    # ========================================================
    # START
    # ========================================================

    def start(self) -> None:
        """Transition the simulation into RUNNING state."""

        with self._lock:

            if self.status != SimulationStatus.INITIALIZED:
                raise SimulationContextError(
                    "Simulation must be initialized before starting."
                )

            self.status = SimulationStatus.RUNNING

            self.record_event(
                event_type="SIMULATION_STARTED",
                description="Simulation execution started.",
                source_id="SimulationContext",
            )

    # ========================================================
    # ADVANCE SIMULATION TIME
    # ========================================================

    def advance_time(
        self,
        elapsed_seconds: float,
    ) -> None:
        """
        Advance the simulated mission clock.

        The clock must never move backwards.

        The EventScheduler determines the elapsed time
        between scheduled events.
        """

        elapsed = self._validate_time(
            elapsed_seconds,
            "elapsed_seconds",
        )

        if elapsed < 0:
            raise SimulationValidationError(
                "elapsed_seconds cannot be negative."
            )

        with self._lock:

            if self.status != SimulationStatus.RUNNING:
                raise SimulationContextError(
                    "Time can only advance while simulation is running."
                )

            new_time = self.current_time_seconds + elapsed

            if not math.isfinite(new_time):
                raise SimulationValidationError(
                    "Simulation clock overflow."
                )

            self.current_time_seconds = new_time

    # ========================================================
    # RECORD EVENT
    # ========================================================

    def record_event(
        self,
        event_type: str,
        description: str = "",
        source_id: Optional[str] = None,
        target_id: Optional[str] = None,
        severity: str = "INFO",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> SimulationEvent:
        """Record one chronological simulation event."""

        if (
            not isinstance(event_type, str)
            or not event_type.strip()
        ):
            raise SimulationValidationError(
                "event_type must be a non-empty string."
            )

        if not isinstance(description, str):
            raise SimulationValidationError(
                "description must be a string."
            )

        if metadata is not None and not isinstance(
            metadata,
            dict,
        ):
            raise SimulationValidationError(
                "metadata must be a dictionary."
            )

        with self._lock:

            event = SimulationEvent(
                event_id=str(uuid.uuid4()),
                event_type=event_type,
                timestamp_seconds=self.current_time_seconds,
                description=description,
                source_id=source_id,
                target_id=target_id,
                severity=severity,
                metadata=copy.deepcopy(metadata or {}),
            )

            self.events.append(event)

            return event

    # ========================================================
    # RECORD METRIC
    # ========================================================

    def record_metric(
        self,
        metric_name: str,
        value: Any,
    ) -> None:
        """Append one metric observation."""

        if (
            not isinstance(metric_name, str)
            or not metric_name.strip()
        ):
            raise SimulationValidationError(
                "metric_name must be a non-empty string."
            )

        if isinstance(value, bool):
            raise SimulationValidationError(
                "Boolean values cannot be recorded as metrics."
            )

        if isinstance(value, (int, float)):
            if not math.isfinite(value):
                raise SimulationValidationError(
                    "Numeric metrics must be finite."
                )

        with self._lock:

            self.metrics.setdefault(
                metric_name,
                [],
            ).append(
                copy.deepcopy(value)
            )

    # ========================================================
    # UPDATE NODE STATE
    # ========================================================

    def update_node_state(
        self,
        node_id: str,
        updates: Dict[str, Any],
    ) -> None:
        """Update one known UAV node."""

        if not isinstance(updates, dict) or not updates:
            raise SimulationValidationError(
                "updates must be a non-empty dictionary."
            )

        with self._lock:

            if node_id not in self.node_states:
                raise SimulationValidationError(
                    f"Unknown UAV node: {node_id}"
                )

            self.node_states[node_id].update(
                copy.deepcopy(updates)
            )

    # ========================================================
    # RECORD DETECTION
    # ========================================================

    def record_detection(
        self,
        node_id: str,
        mitigated: bool = False,
    ) -> None:
        """Record a detected security event."""

        if not isinstance(mitigated, bool):
            raise SimulationValidationError(
                "mitigated must be boolean."
            )

        with self._lock:

            if node_id not in self.node_states:
                raise SimulationValidationError(
                    f"Unknown UAV node: {node_id}"
                )

            self.detected_nodes.add(node_id)

            self.node_states[node_id]["detected"] = True

            self.attack_state["detected_events"] += 1

            if mitigated:

                self.mitigated_nodes.add(node_id)

                self.node_states[node_id]["mitigated"] = True

                self.attack_state["mitigated_events"] += 1

    # ========================================================
    # RECORD ERROR
    # ========================================================

    def record_error(
        self,
        component: str,
        message: str,
    ) -> None:
        """Record an error with its source component."""

        if (
            not isinstance(component, str)
            or not component.strip()
        ):
            raise SimulationValidationError(
                "component must be a non-empty string."
            )

        if (
            not isinstance(message, str)
            or not message.strip()
        ):
            raise SimulationValidationError(
                "message must be a non-empty string."
            )

        with self._lock:

            self.errors.append({
                "component": component,
                "message": message,
                "timestamp_seconds": self.current_time_seconds,
            })

    # ========================================================
    # COMPLETE
    # ========================================================

    def complete(self) -> None:
        """Mark a running simulation as completed."""

        with self._lock:

            if self.status != SimulationStatus.RUNNING:
                raise SimulationContextError(
                    "Only a running simulation can be completed."
                )

            self.status = SimulationStatus.COMPLETED

            self.record_event(
                event_type="SIMULATION_COMPLETED",
                description="Simulation completed successfully.",
                source_id="SimulationContext",
            )

    # ========================================================
    # FAIL
    # ========================================================

    def fail(
        self,
        reason: str,
    ) -> None:
        """Mark a simulation as failed."""

        if (
            not isinstance(reason, str)
            or not reason.strip()
        ):
            raise SimulationValidationError(
                "Failure reason cannot be empty."
            )

        with self._lock:

            if self.status in {
                SimulationStatus.COMPLETED,
                SimulationStatus.CANCELLED,
            }:
                raise SimulationContextError(
                    "A terminal simulation cannot be marked failed."
                )

            self.record_error(
                "simulation",
                reason,
            )

            self.status = SimulationStatus.FAILED

    # ========================================================
    # CANCEL
    # ========================================================

    def cancel(
        self,
        reason: str = "Simulation cancelled.",
    ) -> None:
        """Cancel a non-terminal simulation."""

        with self._lock:

            if self.status in {
                SimulationStatus.COMPLETED,
                SimulationStatus.FAILED,
                SimulationStatus.CANCELLED,
            }:
                raise SimulationContextError(
                    "Simulation is already in a terminal state."
                )

            self.status = SimulationStatus.CANCELLED

            self.record_event(
                event_type="SIMULATION_CANCELLED",
                description=reason,
                source_id="SimulationContext",
            )

    # ========================================================
    # SNAPSHOT
    # ========================================================

    def get_snapshot(self) -> Dict[str, Any]:
        """Return a deep-copied snapshot of simulation state."""

        with self._lock:

            return {
                "simulation_id": self.simulation_id,
                "scenario_id": self.scenario_id,
                "repetition": self.repetition,
                "uav_count": self.uav_count,
                "security_enabled": self.security_enabled,
                "status": self.status.value,
                "current_time_seconds": self.current_time_seconds,
                "nodes": list(self.nodes),
                "node_states": copy.deepcopy(self.node_states),
                "network_state": copy.deepcopy(self.network_state),
                "protocol_state": copy.deepcopy(self.protocol_state),
                "attack_state": copy.deepcopy(self.attack_state),
                "metrics": copy.deepcopy(self.metrics),
                "events": [
                    event.to_dict()
                    for event in self.events
                ],
                "errors": copy.deepcopy(self.errors),
                "detected_nodes": sorted(self.detected_nodes),
                "mitigated_nodes": sorted(self.mitigated_nodes),
                "metadata": copy.deepcopy(self.metadata),
            }


# ============================================================
# FACTORY
# ============================================================

def create_simulation_context(
    scenario_id: str,
    repetition: int,
    uav_count: int,
    security_enabled: bool = True,
) -> SimulationContext:
    """
    Create and initialise an isolated simulation context.

    Compatible with SimulationEngine.initialize().
    """

    context = SimulationContext(
        scenario_id=scenario_id,
        repetition=repetition,
        uav_count=uav_count,
        security_enabled=security_enabled,
    )

    context.initialize()

    return context


# ============================================================
# SELF TEST
# ============================================================

def self_test() -> bool:
    """Test the basic simulation context lifecycle."""

    context = create_simulation_context(
        scenario_id="normal",
        repetition=0,
        uav_count=10,
    )

    assert context.status == SimulationStatus.INITIALIZED
    assert len(context.nodes) == 10
    assert context.current_time_seconds == 0.0

    context.start()

    assert context.status == SimulationStatus.RUNNING

    context.advance_time(60.0)
    context.advance_time(240.0)

    assert context.current_time_seconds == 300.0

    context.record_metric(
        "computational_overhead_ms",
        1.25,
    )

    context.update_node_state(
        "UAV-001",
        {"registered": True},
    )

    assert context.node_states["UAV-001"]["registered"]

    context.record_detection(
        "UAV-002",
        mitigated=True,
    )

    assert "UAV-002" in context.detected_nodes
    assert "UAV-002" in context.mitigated_nodes

    context.complete()

    assert context.status == SimulationStatus.COMPLETED

    snapshot = context.get_snapshot()

    assert snapshot["current_time_seconds"] == 300.0
    assert snapshot["status"] == "COMPLETED"
    assert snapshot["uav_count"] == 10

    # Verify the snapshot does not modify internal state.
    snapshot["node_states"]["UAV-001"]["registered"] = False

    assert context.node_states["UAV-001"]["registered"]

    return True


if __name__ == "__main__":

    if self_test():
        print(
            "SAR-Sec simulation context self-test: PASS"
        )