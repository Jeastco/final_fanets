
"""
SAR-Sec FANET — Experiment Configuration

Defines and validates the controlled experimental design.

Experimental scope:
- Baseline condition
- Jamming
- Spoofing
- Replay
- Denial of Service (DoS)

The experiment framework operates on offline simulations.
It does not interact with operational UAVs or live networks.
"""

from __future__ import annotations

import random

from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Tuple

from simulation.simulation_config import (
    SimulationConfig,
    create_default_simulation_config,
)


class ExperimentConfigurationError(Exception):
    """Base exception for experiment configuration errors."""


class ExperimentValidationError(ExperimentConfigurationError):
    """Raised when experiment parameters are invalid."""


ACTIVE_ATTACK_TYPES = (
    "JAMMING",
    "SPOOFING",
    "REPLAY",
    "DOS",
)

BASELINE_CONDITION = "BASELINE"


@dataclass(frozen=True)
class ExperimentCondition:
    """Describes one experimental condition."""

    condition_id: str
    condition_name: str
    attack_type: Optional[str] = None
    security_enabled: bool = True
    description: str = ""

    def validate(self) -> None:

        if not self.condition_id.strip():
            raise ExperimentValidationError(
                "Condition ID cannot be empty."
            )

        if not self.condition_name.strip():
            raise ExperimentValidationError(
                "Condition name cannot be empty."
            )

        if self.attack_type is not None:

            if self.attack_type not in ACTIVE_ATTACK_TYPES:
                raise ExperimentValidationError(
                    f"Unsupported attack type: {self.attack_type}"
                )

        if not isinstance(self.security_enabled, bool):
            raise ExperimentValidationError(
                "security_enabled must be boolean."
            )

    def to_dict(self) -> Dict[str, Any]:

        return {
            "condition_id": self.condition_id,
            "condition_name": self.condition_name,
            "attack_type": self.attack_type,
            "security_enabled": self.security_enabled,
            "description": self.description,
        }


@dataclass(frozen=True)
class ExperimentConfig:
    """
    Central configuration for the SAR-Sec experiment campaign.

    The default design contains:
    5 UAV populations × 5 conditions × 5 repetitions = 125 runs.
    """

    experiment_name: str = (
        "SAR-Sec FANET Security and Performance Evaluation"
    )

    experiment_id: str = "SAR-SEC-EXP-001"

    research_title: str = (
        "An Efficient Security Protocol for Search and Rescue "
        "Flying Ad Hoc Networks Applications"
    )

    simulation_config: SimulationConfig = field(
        default_factory=create_default_simulation_config
    )

    uav_populations: Tuple[int, ...] = (
        10,
        20,
        30,
        40,
        50,
    )

    repetitions: int = 5

    random_seed: int = 42

    conditions: Tuple[ExperimentCondition, ...] = field(
        default_factory=lambda: (
            ExperimentCondition(
                condition_id="BASELINE",
                condition_name="Baseline",
                attack_type=None,
                security_enabled=True,
                description=(
                    "Normal protocol operation without an active attack."
                ),
            ),
            ExperimentCondition(
                condition_id="SAR-JAM-001",
                condition_name="Jamming",
                attack_type="JAMMING",
                description=(
                    "Controlled synthetic jamming scenario."
                ),
            ),
            ExperimentCondition(
                condition_id="SAR-SPOOF-001",
                condition_name="Spoofing",
                attack_type="SPOOFING",
                description=(
                    "Controlled synthetic identity spoofing scenario."
                ),
            ),
            ExperimentCondition(
                condition_id="SAR-REPLAY-001",
                condition_name="Replay",
                attack_type="REPLAY",
                description=(
                    "Controlled synthetic replay scenario."
                ),
            ),
            ExperimentCondition(
                condition_id="SAR-DOS-001",
                condition_name="Denial of Service",
                attack_type="DOS",
                description=(
                    "Controlled synthetic resource exhaustion scenario."
                ),
            ),
        )
    )

    output_directory: str = "results/experiments"

    collect_raw_measurements: bool = True

    collect_aggregated_metrics: bool = True

    generate_reports: bool = True

    continue_on_error: bool = False

    def validate(self) -> None:
        """Validate the complete experimental configuration."""

        if not self.experiment_name.strip():
            raise ExperimentValidationError(
                "Experiment name cannot be empty."
            )

        if not self.experiment_id.strip():
            raise ExperimentValidationError(
                "Experiment ID cannot be empty."
            )

        if not self.uav_populations:
            raise ExperimentValidationError(
                "At least one UAV population is required."
            )

        if len(set(self.uav_populations)) != len(
            self.uav_populations
        ):
            raise ExperimentValidationError(
                "UAV population values must be unique."
            )

        for population in self.uav_populations:

            if (
                isinstance(population, bool)
                or not isinstance(population, int)
                or population <= 0
            ):
                raise ExperimentValidationError(
                    "UAV populations must be positive integers."
                )

        if (
            isinstance(self.repetitions, bool)
            or not isinstance(self.repetitions, int)
            or self.repetitions <= 0
        ):
            raise ExperimentValidationError(
                "Repetitions must be a positive integer."
            )

        if (
            isinstance(self.random_seed, bool)
            or not isinstance(self.random_seed, int)
        ):
            raise ExperimentValidationError(
                "Random seed must be an integer."
            )

        if not self.output_directory.strip():
            raise ExperimentValidationError(
                "Output directory cannot be empty."
            )

        self.simulation_config.validate()

        if self.simulation_config.repetitions != self.repetitions:
            raise ExperimentValidationError(
                "Experiment repetitions must match "
                "SimulationConfig repetitions."
            )

        if (
            self.simulation_config.random_seed
            != self.random_seed
        ):
            raise ExperimentValidationError(
                "Experiment random seed must match "
                "SimulationConfig random seed."
            )

        condition_ids = [
            condition.condition_id
            for condition in self.conditions
        ]

        if len(condition_ids) != len(set(condition_ids)):
            raise ExperimentValidationError(
                "Condition IDs must be unique."
            )

        for condition in self.conditions:
            condition.validate()

        baseline_conditions = [
            condition
            for condition in self.conditions
            if condition.attack_type is None
        ]

        if len(baseline_conditions) != 1:
            raise ExperimentValidationError(
                "Exactly one baseline condition is required."
            )

        configured_attacks = {
            condition.attack_type
            for condition in self.conditions
            if condition.attack_type is not None
        }

        if configured_attacks != set(ACTIVE_ATTACK_TYPES):
            raise ExperimentValidationError(
                "Experimental conditions must include exactly "
                "JAMMING, SPOOFING, REPLAY and DOS."
            )

        if not all(
            isinstance(value, bool)
            for value in (
                self.collect_raw_measurements,
                self.collect_aggregated_metrics,
                self.generate_reports,
                self.continue_on_error,
            )
        ):
            raise ExperimentValidationError(
                "Experiment collection and execution options "
                "must be boolean."
            )

    # --------------------------------------------------------
    # EXPERIMENT COUNTS
    # --------------------------------------------------------

    def get_condition_count(self) -> int:

        return len(self.conditions)

    def get_population_count(self) -> int:

        return len(self.uav_populations)

    def get_total_runs(self) -> int:

        return (
            self.get_population_count()
            * self.get_condition_count()
            * self.repetitions
        )

    def get_baseline_runs(self) -> int:

        return (
            self.get_population_count()
            * self.repetitions
        )

    def get_attack_runs(self) -> int:

        return (
            self.get_population_count()
            * len(ACTIVE_ATTACK_TYPES)
            * self.repetitions
        )

    # --------------------------------------------------------
    # REPRODUCIBILITY
    # --------------------------------------------------------

    def get_random_generator(
        self,
        population: int,
        condition_id: str,
        repetition: int,
    ) -> random.Random:
        """
        Generate a deterministic random generator for a run.

        The seed is derived from stable experiment parameters.
        """

        if population not in self.uav_populations:
            raise ExperimentValidationError(
                f"Unconfigured UAV population: {population}"
            )

        if repetition < 0 or repetition >= self.repetitions:
            raise ExperimentValidationError(
                "Repetition index is outside the configured range."
            )

        if condition_id not in {
            condition.condition_id
            for condition in self.conditions
        }:
            raise ExperimentValidationError(
                f"Unknown condition: {condition_id}"
            )

        condition_index = next(
            index
            for index, condition in enumerate(self.conditions)
            if condition.condition_id == condition_id
        )

        population_index = self.uav_populations.index(population)

        seed = (
            self.random_seed
            + population_index * 100_000
            + condition_index * 10_000
            + repetition
        )

        return random.Random(seed)

    # --------------------------------------------------------
    # CONDITION LOOKUP
    # --------------------------------------------------------

    def get_condition(
        self,
        condition_id: str,
    ) -> ExperimentCondition:

        for condition in self.conditions:

            if condition.condition_id == condition_id:
                return condition

        raise ExperimentValidationError(
            f"Experiment condition not found: {condition_id}"
        )

    # --------------------------------------------------------
    # SERIALIZATION
    # --------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:

        return {
            "experiment_name": self.experiment_name,
            "experiment_id": self.experiment_id,
            "research_title": self.research_title,
            "uav_populations": list(self.uav_populations),
            "repetitions": self.repetitions,
            "random_seed": self.random_seed,
            "conditions": [
                condition.to_dict()
                for condition in self.conditions
            ],
            "simulation_config": (
                self.simulation_config.to_dict()
            ),
            "output_directory": self.output_directory,
            "collect_raw_measurements": (
                self.collect_raw_measurements
            ),
            "collect_aggregated_metrics": (
                self.collect_aggregated_metrics
            ),
            "generate_reports": self.generate_reports,
            "continue_on_error": self.continue_on_error,
            "total_runs": self.get_total_runs(),
            "baseline_runs": self.get_baseline_runs(),
            "attack_runs": self.get_attack_runs(),
        }


def create_default_experiment_config() -> ExperimentConfig:
    """Create and validate the default experiment configuration."""

    config = ExperimentConfig()

    config.validate()

    return config
