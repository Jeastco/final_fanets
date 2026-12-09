"""
SAR-Sec FANET - Attack Simulator
================================

Orchestrates the four approved offline attack models:

    JAMMING
    SPOOFING
    REPLAY
    DOS

Responsibilities:
- Load attack configurations
- Select the appropriate attack implementation
- Execute synthetic attack models
- Preserve model execution results
- Record execution failures
- Produce execution summaries

IMPORTANT:
Successful attack execution does not prove that SAR-Sec
was compromised, detected the attack, or mitigated it.
"""

from __future__ import annotations

import copy
import threading

from dataclasses import asdict, is_dataclass
from typing import Any, Dict, List, Mapping, Optional, Type

from attacks.attack_base import BaseAttack

from attacks.attack_config import (
    AttackScenarioRegistry,
    AttackSimulationConfig,
    create_default_attack_configuration,
)

from attacks.attack_models import (
    AttackType,
)

from attacks.jamming import JammingAttack
from attacks.spoofing import SpoofingAttack
from attacks.replay import ReplayAttack
from attacks.dos import DoSAttack


class AttackSimulatorError(RuntimeError):
    """Raised when attack execution fails."""


class AttackSimulatorValidationError(ValueError):
    """Raised when attack configuration is invalid."""


class AttackSimulator:
    """
    Executes configured synthetic attack models.

    Each scenario receives a new attack instance.
    """

    ATTACK_IMPLEMENTATIONS: Dict[
        AttackType,
        Type[BaseAttack],
    ] = {
        AttackType.JAMMING: JammingAttack,
        AttackType.SPOOFING: SpoofingAttack,
        AttackType.REPLAY: ReplayAttack,
        AttackType.DOS: DoSAttack,
    }

    def __init__(
        self,
        simulation_config: Optional[Any] = None,
        scenario_registry: Optional[
            AttackScenarioRegistry
        ] = None,
        simulation_context: Optional[
            Dict[str, Any]
        ] = None,
        scenario_contexts: Optional[
            Dict[str, Dict[str, Any]]
        ] = None,
    ) -> None:

        if isinstance(simulation_config, Mapping):

            supplied = simulation_config

            simulation_config = supplied.get(
                "simulation"
            )

            if scenario_registry is None:
                scenario_registry = supplied.get(
                    "scenarios"
                )

        if (
            simulation_config is None
            or scenario_registry is None
        ):

            defaults = (
                create_default_attack_configuration()
            )

            if simulation_config is None:
                simulation_config = defaults[
                    "simulation"
                ]

            if scenario_registry is None:
                scenario_registry = defaults[
                    "scenarios"
                ]

        if not isinstance(
            simulation_config,
            AttackSimulationConfig,
        ):
            raise AttackSimulatorValidationError(
                "simulation_config must be "
                "AttackSimulationConfig."
            )

        if not isinstance(
            scenario_registry,
            AttackScenarioRegistry,
        ):
            raise AttackSimulatorValidationError(
                "scenario_registry must be "
                "AttackScenarioRegistry."
            )

        if simulation_context is None:
            simulation_context = {}

        if scenario_contexts is None:
            scenario_contexts = {}

        if not isinstance(
            simulation_context,
            dict,
        ):
            raise AttackSimulatorValidationError(
                "simulation_context must be a dictionary."
            )

        if not isinstance(
            scenario_contexts,
            dict,
        ):
            raise AttackSimulatorValidationError(
                "scenario_contexts must be a dictionary."
            )

        self.simulation_config = simulation_config
        self.scenario_registry = scenario_registry

        self.simulation_context = copy.deepcopy(
            simulation_context
        )

        self.scenario_contexts = copy.deepcopy(
            scenario_contexts
        )

        self.results: List[
            Dict[str, Any]
        ] = []

        self.execution_errors: List[
            Dict[str, str]
        ] = []

        self._lock = threading.RLock()

        self._validate_registry()

    # ========================================================
    # VALIDATION
    # ========================================================

    def _validate_registry(self) -> None:

        for scenario in (
            self.scenario_registry.get_all()
        ):

            if scenario.attack_type not in (
                self.ATTACK_IMPLEMENTATIONS
            ):
                raise AttackSimulatorValidationError(
                    f"Unsupported attack type: "
                    f"{scenario.attack_type}"
                )

            end_time = (
                scenario.start_time_seconds
                + scenario.duration_seconds
            )

            if end_time > (
                self.simulation_config
                .simulation_duration_seconds
            ):
                raise AttackSimulatorValidationError(
                    f"Scenario exceeds simulation duration: "
                    f"{scenario.scenario_id}"
                )

    # ========================================================
    # ATTACK CLASS
    # ========================================================

    def _get_attack_class(
        self,
        attack_type: AttackType,
    ) -> Type[BaseAttack]:

        attack_class = (
            self.ATTACK_IMPLEMENTATIONS.get(
                attack_type
            )
        )

        if attack_class is None:
            raise AttackSimulatorValidationError(
                f"No implementation registered for "
                f"{attack_type}."
            )

        return attack_class

    # ========================================================
    # SCENARIO CONTEXT
    # ========================================================

    def _get_scenario_context(
        self,
        scenario_id: str,
    ) -> Dict[str, Any]:

        context = copy.deepcopy(
            self.simulation_context
        )

        specific = copy.deepcopy(
            self.scenario_contexts.get(
                scenario_id,
                {},
            )
        )

        context.update(specific)

        return context

    # ========================================================
    # EXECUTE ONE SCENARIO
    # ========================================================

    def run_scenario(
        self,
        scenario_id: str,
    ) -> Dict[str, Any]:

        scenario = (
            self.scenario_registry.get(
                scenario_id
            )
        )

        if scenario is None:
            raise AttackSimulatorValidationError(
                f"Scenario not found: {scenario_id}"
            )

        if not scenario.enabled:
            raise AttackSimulatorValidationError(
                f"Scenario disabled: {scenario_id}"
            )

        attack_class = self._get_attack_class(
            scenario.attack_type
        )

        attack_configuration = (
            scenario.to_attack_configuration()
        )

        context = self._get_scenario_context(
            scenario_id
        )

        attack = attack_class(
            attack_configuration,
            context,
        )

        try:

            execution_output = attack.run()

            if not isinstance(
                execution_output,
                dict,
            ):
                raise AttackSimulatorError(
                    "Attack.run() must return a dictionary."
                )

            attack_result = attack.get_result()

            if not is_dataclass(
                attack_result
            ):
                raise AttackSimulatorError(
                    "Attack result must be a dataclass."
                )

            record = {
                "scenario_id":
                    scenario.scenario_id,

                "attack_type":
                    scenario.attack_type.value,

                "severity":
                    scenario.severity.value,

                "status":
                    "completed",

                "execution_output":
                    copy.deepcopy(
                        execution_output
                    ),

                "attack_result":
                    attack_result.to_dict(),
            }

            with self._lock:
                self.results.append(record)

            return record

        except Exception as exc:

            error_record = {
                "scenario_id":
                    scenario.scenario_id,

                "attack_type":
                    scenario.attack_type.value,

                "error_type":
                    type(exc).__name__,

                "error":
                    str(exc),
            }

            with self._lock:
                self.execution_errors.append(
                    error_record
                )

            raise AttackSimulatorError(
                f"Scenario {scenario_id} failed: {exc}"
            ) from exc

    # ========================================================
    # EXECUTE ALL ENABLED SCENARIOS
    # ========================================================

    def run_all(
        self,
        continue_on_error: bool = False,
    ) -> List[Dict[str, Any]]:

        if not isinstance(
            continue_on_error,
            bool,
        ):
            raise AttackSimulatorValidationError(
                "continue_on_error must be boolean."
            )

        with self._lock:
            self.results.clear()
            self.execution_errors.clear()

        scenarios = (
            self.scenario_registry.get_enabled()
        )

        if not scenarios:
            raise AttackSimulatorValidationError(
                "No enabled attack scenarios."
            )

        for scenario in scenarios:

            try:
                self.run_scenario(
                    scenario.scenario_id
                )

            except AttackSimulatorError:

                if not continue_on_error:
                    raise

        return self.get_results()

    # ========================================================
    # RESULTS
    # ========================================================

    def get_results(self) -> List[Dict[str, Any]]:

        with self._lock:
            return copy.deepcopy(
                self.results
            )

    def get_execution_errors(
        self,
    ) -> List[Dict[str, str]]:

        with self._lock:
            return copy.deepcopy(
                self.execution_errors
            )

    # ========================================================
    # SUMMARY
    # ========================================================

    def get_summary(self) -> Dict[str, Any]:

        with self._lock:

            completed = len(
                self.results
            )

            failed = len(
                self.execution_errors
            )

            model_successes = sum(
                record.get(
                    "attack_result",
                    {}
                ).get("success") is True
                for record in self.results
            )

            return {
                "simulation_duration_seconds":
                    self.simulation_config
                    .simulation_duration_seconds,

                "configured_repetitions":
                    self.simulation_config.repetitions,

                "registered_scenarios":
                    self.scenario_registry.count(),

                "enabled_scenarios":
                    len(
                        self.scenario_registry.get_enabled()
                    ),

                "completed_scenarios":
                    completed,

                "failed_scenarios":
                    failed,

                "total_executed_scenarios":
                    completed + failed,

                "attack_model_successes":
                    model_successes,

                "execution_success_rate":
                    (
                        completed / (completed + failed)
                        if completed + failed
                        else 0.0
                    ),

                "protocol_detections":
                    None,

                "protocol_mitigations":
                    None,

                "active_attack_types": [
                    attack_type.value
                    for attack_type
                    in self.ATTACK_IMPLEMENTATIONS
                ],
            }

    # ========================================================
    # RESET
    # ========================================================

    def reset(self) -> None:

        with self._lock:
            self.results.clear()
            self.execution_errors.clear()


# ============================================================
# DEFAULT FACTORY
# ============================================================

def create_default_attack_simulator(
    simulation_context: Optional[
        Dict[str, Any]
    ] = None,
    scenario_contexts: Optional[
        Dict[str, Dict[str, Any]]
    ] = None,
) -> AttackSimulator:

    configuration = (
        create_default_attack_configuration()
    )

    return AttackSimulator(
        simulation_config=configuration["simulation"],
        scenario_registry=configuration["scenarios"],
        simulation_context=simulation_context,
        scenario_contexts=scenario_contexts,
    )