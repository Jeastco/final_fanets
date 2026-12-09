"""
SAR-Sec FANET - Simulation Attack Adapter
=========================================

Connects offline attack models to SimulationContext.

Responsibilities:
- Execute configured synthetic attack scenarios
- Track attack activation and expiration
- Expose active attack state
- Record model execution results
- Record genuine protocol defensive outcomes
- Produce security summaries

IMPORTANT:
The adapter does not fabricate successful detection or mitigation.

Network and protocol components must supply actual outcomes.
"""

from __future__ import annotations

import copy
import math
import threading
import time

from typing import Any, Dict, List, Mapping, Optional

from attacks.attack_simulator import (
    AttackSimulator,
)

from attacks.attack_config import (
    AttackScenarioRegistry,
)

from attacks.attack_models import (
    AttackType,
)

from simulation.simulation_context import (
    SimulationContext,
    SimulationStatus,
)


class AttackAdapterError(RuntimeError):
    """Raised when attack adapter execution fails."""


class AttackAdapterValidationError(ValueError):
    """Raised when attack adapter input is invalid."""


class AttackAdapter:
    """
    Coordinates synthetic attacks within one simulation context.

    Attack execution and protocol defence remain separate.
    """

    SUPPORTED_ATTACK_TYPES = frozenset({
        AttackType.JAMMING,
        AttackType.SPOOFING,
        AttackType.REPLAY,
        AttackType.DOS,
    })

    def __init__(
        self,
        context: SimulationContext,
        attack_simulator: AttackSimulator,
        scenario_registry: Optional[
            AttackScenarioRegistry
        ] = None,
        collect_events: bool = True,
        collect_metrics: bool = True,
    ) -> None:

        if not isinstance(
            context,
            SimulationContext,
        ):
            raise AttackAdapterValidationError(
                "context must be a SimulationContext."
            )

        if not isinstance(
            attack_simulator,
            AttackSimulator,
        ):
            raise AttackAdapterValidationError(
                "attack_simulator must be an AttackSimulator."
            )

        registry = (
            scenario_registry
            or attack_simulator.scenario_registry
        )

        if not isinstance(
            registry,
            AttackScenarioRegistry,
        ):
            raise AttackAdapterValidationError(
                "Invalid scenario registry."
            )

        if (
            registry
            is not attack_simulator.scenario_registry
        ):
            raise AttackAdapterValidationError(
                "Adapter and simulator must share the registry."
            )

        self.context = context
        self.attack_simulator = attack_simulator
        self.scenario_registry = registry

        self.collect_events = bool(
            collect_events
        )

        self.collect_metrics = bool(
            collect_metrics
        )

        self.results: List[
            Dict[str, Any]
        ] = []

        self.execution_errors: List[
            Dict[str, str]
        ] = []

        # scenario_id -> active attack metadata
        self._active_attacks: Dict[
            str,
            Dict[str, Any]
        ] = {}

        self._lock = threading.RLock()

        self._validate_configuration()

    # ========================================================
    # VALIDATION
    # ========================================================

    def _validate_configuration(self) -> None:

        for scenario in (
            self.scenario_registry.get_all()
        ):

            if scenario.attack_type not in (
                self.SUPPORTED_ATTACK_TYPES
            ):
                raise AttackAdapterValidationError(
                    f"Unsupported attack type: "
                    f"{scenario.attack_type}"
                )

            end_time = (
                scenario.start_time_seconds
                + scenario.duration_seconds
            )

            if end_time > (
                self.attack_simulator
                .simulation_config
                .simulation_duration_seconds
            ):
                raise AttackAdapterValidationError(
                    f"Attack exceeds simulation duration: "
                    f"{scenario.scenario_id}"
                )

    def _ensure_ready(self) -> None:

        if self.context.status not in (
            SimulationStatus.INITIALIZED,
            SimulationStatus.RUNNING,
        ):
            raise AttackAdapterError(
                "Simulation context is not ready."
            )

        if not self.context.nodes:
            raise AttackAdapterError(
                "Simulation context contains no UAVs."
            )

    # ========================================================
    # SCENARIO LOOKUP
    # ========================================================

    def get_scenario(
        self,
        scenario_id: str,
    ):

        if (
            not isinstance(scenario_id, str)
            or not scenario_id.strip()
        ):
            raise AttackAdapterValidationError(
                "scenario_id must be non-empty."
            )

        scenario = self.scenario_registry.get(
            scenario_id
        )

        if scenario is None:
            raise AttackAdapterValidationError(
                f"Scenario not found: {scenario_id}"
            )

        if not scenario.enabled:
            raise AttackAdapterValidationError(
                f"Scenario disabled: {scenario_id}"
            )

        return scenario

    # ========================================================
    # ATTACK CONTEXT
    # ========================================================

    def _prepare_scenario_context(
        self,
        scenario_id: str,
    ) -> Dict[str, Any]:

        scenario = self.get_scenario(
            scenario_id
        )

        return {
            "simulation_id":
                self.context.simulation_id,

            "scenario_id":
                scenario_id,

            "repetition":
                self.context.repetition,

            "uav_count":
                self.context.uav_count,

            "security_enabled":
                self.context.security_enabled,

            "current_time_seconds":
                self.context.current_time_seconds,

            "nodes":
                list(self.context.nodes),

            "uav_ids":
                list(self.context.nodes),

            "network_state":
                copy.deepcopy(
                    self.context.network_state
                ),

            # Defensive results are deliberately unknown.
            "detection_results": {},
            "mitigation_results": {},

            "protocol_outcomes_available": False,

            "input_provenance":
                "synthetic_test_fixture",
        }

    # ========================================================
    # EXECUTE ATTACK
    # ========================================================

    def execute_attack(
        self,
        scenario_id: str,
    ) -> Dict[str, Any]:

        self._ensure_ready()

        scenario = self.get_scenario(
            scenario_id
        )

        current_time = float(
            self.context.current_time_seconds
        )

        start_time = float(
            scenario.start_time_seconds
        )

        end_time = (
            start_time
            + float(scenario.duration_seconds)
        )

        if not (
            start_time <= current_time <= end_time
        ):
            raise AttackAdapterValidationError(
                f"Scenario {scenario_id} is outside "
                "its execution window."
            )

        with self._lock:

            if scenario_id in self._active_attacks:
                raise AttackAdapterError(
                    f"Attack already active: {scenario_id}"
                )

        self.attack_simulator.scenario_contexts[
            scenario_id
        ] = self._prepare_scenario_context(
            scenario_id
        )

        started = time.perf_counter()

        try:

            raw_result = (
                self.attack_simulator.run_scenario(
                    scenario_id
                )
            )

            elapsed_ms = (
                time.perf_counter() - started
            ) * 1000.0

            attack_result = raw_result.get(
                "attack_result"
            )

            if not isinstance(
                attack_result,
                dict,
            ):
                raise AttackAdapterError(
                    "Attack simulator returned an invalid result."
                )

            model_success = attack_result.get(
                "success"
            )

            if not isinstance(
                model_success,
                bool,
            ):
                raise AttackAdapterError(
                    "Attack model success must be boolean."
                )

            normalized = {
                "simulation_id":
                    self.context.simulation_id,

                "scenario_id":
                    scenario_id,

                "attack_type":
                    scenario.attack_type.value,

                "severity":
                    scenario.severity.value,

                "repetition":
                    self.context.repetition,

                "uav_count":
                    self.context.uav_count,

                "simulation_time_seconds":
                    current_time,

                "attack_start_seconds":
                    start_time,

                "attack_end_seconds":
                    end_time,

                "execution_time_ms":
                    elapsed_ms,

                "attack_execution_completed":
                    True,

                "attack_model_success":
                    model_success,

                "attack_result":
                    copy.deepcopy(
                        attack_result
                    ),

                "execution_output":
                    copy.deepcopy(
                        raw_result.get(
                            "execution_output"
                        )
                    ),

                # Genuine defence remains unknown.
                "protocol_detected":
                    None,

                "protocol_mitigated":
                    None,

                "protocol_outcome_recorded":
                    False,
            }

            with self._lock:

                self.results.append(
                    normalized
                )

                self._active_attacks[
                    scenario_id
                ] = {
                    "scenario_id":
                        scenario_id,

                    "attack_type":
                        scenario.attack_type.value,

                    "start_time_seconds":
                        start_time,

                    "end_time_seconds":
                        end_time,

                    "active":
                        True,
                }

            if self.collect_events:

                self.context.record_event(
                    event_type="ATTACK_ACTIVATED",
                    description=(
                        f"Simulated "
                        f"{scenario.attack_type.value} "
                        f"attack activated."
                    ),
                    source_id="AttackAdapter",
                    metadata={
                        "scenario_id":
                            scenario_id,

                        "attack_type":
                            scenario.attack_type.value,

                        "end_time_seconds":
                            end_time,
                    },
                )

            if self.collect_metrics:

                self.context.record_metric(
                    "attack_execution_time_ms",
                    elapsed_ms,
                )

            return normalized

        except Exception as exc:

            error_record = {
                "scenario_id":
                    scenario_id,

                "error_type":
                    type(exc).__name__,

                "error":
                    str(exc),
            }

            with self._lock:
                self.execution_errors.append(
                    error_record
                )

            if self.collect_events:

                self.context.record_event(
                    event_type="ATTACK_EXECUTION_FAILED",
                    description=(
                        f"Attack execution failed: "
                        f"{scenario_id}"
                    ),
                    source_id="AttackAdapter",
                    metadata=error_record,
                )

            raise AttackAdapterError(
                f"Failed to execute attack "
                f"{scenario_id}: {exc}"
            ) from exc

    # ========================================================
    # ACTIVE ATTACK STATE
    # ========================================================

    def get_active_attacks(
        self,
        current_time: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        """
        Return attacks active at the specified simulation time.

        This allows the network model to check whether
        jamming interference should currently be applied.
        """

        now = (
            self.context.current_time_seconds
            if current_time is None
            else float(current_time)
        )

        with self._lock:

            active = []

            for attack in self._active_attacks.values():

                if (
                    attack["active"]
                    and attack["start_time_seconds"]
                    <= now
                    < attack["end_time_seconds"]
                ):
                    active.append(
                        dict(attack)
                    )

            return active

    def is_attack_active(
        self,
        attack_type: str,
        current_time: Optional[float] = None,
    ) -> bool:

        return any(
            attack["attack_type"] == attack_type
            for attack in self.get_active_attacks(
                current_time
            )
        )

    # ========================================================
    # EXPIRE ATTACK
    # ========================================================

    def expire_attack(
        self,
        scenario_id: str,
    ) -> None:

        with self._lock:

            attack = self._active_attacks.get(
                scenario_id
            )

            if attack is None:
                return

            attack["active"] = False

        if self.collect_events:

            self.context.record_event(
                event_type="ATTACK_EXPIRED",
                description=(
                    f"Simulated attack ended: "
                    f"{scenario_id}"
                ),
                source_id="AttackAdapter",
                metadata={
                    "scenario_id":
                        scenario_id
                },
            )

    # ========================================================
    # RECORD GENUINE DEFENSIVE OUTCOME
    # ========================================================

    def record_protocol_outcome(
        self,
        scenario_id: str,
        detected: bool,
        mitigated: bool,
        affected_uav_id: Optional[str] = None,
        metadata: Optional[
            Mapping[str, Any]
        ] = None,
    ) -> Dict[str, Any]:

        if not isinstance(detected, bool):
            raise AttackAdapterValidationError(
                "detected must be boolean."
            )

        if not isinstance(mitigated, bool):
            raise AttackAdapterValidationError(
                "mitigated must be boolean."
            )

        if mitigated and not detected:
            raise AttackAdapterValidationError(
                "Mitigation cannot be true without detection."
            )

        self.get_scenario(
            scenario_id
        )

        if (
            affected_uav_id is not None
            and affected_uav_id not in self.context.nodes
        ):
            raise AttackAdapterValidationError(
                f"Unknown UAV: {affected_uav_id}"
            )

        if (
            metadata is not None
            and not isinstance(metadata, Mapping)
        ):
            raise AttackAdapterValidationError(
                "metadata must be a mapping."
            )

        with self._lock:

            matching = [
                item
                for item in self.results
                if item["scenario_id"] == scenario_id
            ]

            if not matching:
                raise AttackAdapterError(
                    "Attack must execute before recording "
                    "its defensive outcome."
                )

            result = matching[-1]

            if result["protocol_outcome_recorded"]:
                raise AttackAdapterError(
                    "Protocol outcome already recorded."
                )

        outcome = {
            "scenario_id":
                scenario_id,

            "detected":
                detected,

            "mitigated":
                mitigated,

            "affected_uav_id":
                affected_uav_id,

            "simulation_time_seconds":
                self.context.current_time_seconds,

            "metadata":
                copy.deepcopy(
                    dict(metadata or {})
                ),
        }

        if detected and affected_uav_id is not None:

            self.context.record_detection(
                node_id=affected_uav_id,
                mitigated=mitigated,
            )

        with self._lock:

            result["protocol_detected"] = detected
            result["protocol_mitigated"] = mitigated
            result["protocol_outcome_recorded"] = True
            result["protocol_outcome"] = outcome

        if self.collect_events:

            self.context.record_event(
                event_type="PROTOCOL_ATTACK_OUTCOME",
                description=(
                    f"Defensive outcome recorded for "
                    f"{scenario_id}."
                ),
                source_id="AttackAdapter",
                target_id=affected_uav_id,
                metadata=outcome,
            )

        return outcome

    # ========================================================
    # EXECUTE ELIGIBLE SCENARIOS
    # ========================================================

    def execute_all(
        self,
        continue_on_error: bool = False,
    ) -> List[Dict[str, Any]]:

        self._ensure_ready()

        results = []

        for scenario in (
            self.scenario_registry.get_enabled()
        ):

            now = self.context.current_time_seconds

            if now < scenario.start_time_seconds:
                continue

            if now > (
                scenario.start_time_seconds
                + scenario.duration_seconds
            ):
                continue

            try:

                results.append(
                    self.execute_attack(
                        scenario.scenario_id
                    )
                )

            except AttackAdapterError:

                if not continue_on_error:
                    raise

        return results

    # ========================================================
    # RESULTS
    # ========================================================

    def get_results(self) -> List[Dict[str, Any]]:

        with self._lock:
            return copy.deepcopy(
                self.results
            )

    # ========================================================
    # SUMMARY
    # ========================================================

    def get_summary(self) -> Dict[str, Any]:

        with self._lock:

            total = len(self.results)

            outcomes = [
                item
                for item in self.results
                if item.get(
                    "protocol_outcome_recorded"
                ) is True
            ]

            detected = sum(
                item.get(
                    "protocol_detected"
                ) is True
                for item in outcomes
            )

            mitigated = sum(
                item.get(
                    "protocol_mitigated"
                ) is True
                for item in outcomes
            )

            model_successes = sum(
                item.get(
                    "attack_model_success"
                ) is True
                for item in self.results
            )

            return {
                "simulation_id":
                    self.context.simulation_id,

                "repetition":
                    self.context.repetition,

                "uav_count":
                    self.context.uav_count,

                "total_attack_scenarios_executed":
                    total,

                "attack_model_successes":
                    model_successes,

                "protocol_outcomes_recorded":
                    len(outcomes),

                "protocol_detections":
                    detected,

                "protocol_mitigations":
                    mitigated,

                "detection_rate":
                    (
                        detected / len(outcomes)
                        if outcomes
                        else None
                    ),

                "mitigation_rate":
                    (
                        mitigated / detected
                        if detected
                        else None
                    ),

                "execution_errors":
                    len(self.execution_errors),

                "supported_attack_types":
                    sorted(
                        item.value
                        for item
                        in self.SUPPORTED_ATTACK_TYPES
                    ),
            }