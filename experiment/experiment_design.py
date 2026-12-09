
"""
SAR-Sec FANET — Experiment Design

Generates and manages the experimental run matrix.

Default design:
- 5 UAV population levels
- 5 experimental conditions
- 5 repetitions
- 125 planned simulation runs

Conditions:
- BASELINE
- JAMMING
- SPOOFING
- REPLAY
- DOS

All experiments are controlled, offline simulations.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from experiment.experiment_config import (
    ExperimentConfig,
    ExperimentConfigurationError,
    create_default_experiment_config,
)


class ExperimentDesignError(Exception):
    """Base exception for experiment design errors."""


class ExperimentDesignValidationError(ExperimentDesignError):
    """Raised when an experiment design is invalid."""


@dataclass(frozen=True)
class ExperimentRun:
    """Represents one planned simulation run."""

    run_id: str
    experiment_id: str
    population: int
    condition_id: str
    condition_name: str
    attack_type: Optional[str]
    repetition: int
    random_seed: int
    security_enabled: bool
    simulation_duration_seconds: float

    def to_dict(self) -> Dict[str, Any]:

        return {
            "run_id": self.run_id,
            "experiment_id": self.experiment_id,
            "population": self.population,
            "condition_id": self.condition_id,
            "condition_name": self.condition_name,
            "attack_type": self.attack_type,
            "repetition": self.repetition,
            "random_seed": self.random_seed,
            "security_enabled": self.security_enabled,
            "simulation_duration_seconds": (
                self.simulation_duration_seconds
            ),
        }


class ExperimentDesign:
    """
    Builds and validates the complete experiment run matrix.
    """

    def __init__(
        self,
        config: Optional[ExperimentConfig] = None,
    ) -> None:

        self.config = (
            config
            if config is not None
            else create_default_experiment_config()
        )

        try:
            self.config.validate()
        except ExperimentConfigurationError:
            raise
        except Exception as exc:
            raise ExperimentDesignValidationError(
                f"Invalid experiment configuration: {exc}"
            ) from exc

        self._runs: List[ExperimentRun] = []

        self._generate_design()

        self.validate_design()

    # --------------------------------------------------------
    # RUN GENERATION
    # --------------------------------------------------------

    def _generate_design(self) -> None:
        """Generate all population-condition-repetition combinations."""

        self._runs.clear()

        duration = (
            self.config.simulation_config
            .simulation_duration_seconds
        )

        for population in self.config.uav_populations:

            for condition in self.config.conditions:

                for repetition in range(self.config.repetitions):

                    rng = self.config.get_random_generator(
                        population=population,
                        condition_id=condition.condition_id,
                        repetition=repetition,
                    )

                    # Consume the first deterministic value to
                    # derive a per-run seed without using a
                    # global random generator.
                    run_seed = rng.getrandbits(32)

                    run_id = (
                        f"{self.config.experiment_id}"
                        f"-N{population:03d}"
                        f"-{condition.condition_id}"
                        f"-R{repetition + 1:02d}"
                    )

                    run = ExperimentRun(
                        run_id=run_id,
                        experiment_id=self.config.experiment_id,
                        population=population,
                        condition_id=condition.condition_id,
                        condition_name=condition.condition_name,
                        attack_type=condition.attack_type,
                        repetition=repetition,
                        random_seed=run_seed,
                        security_enabled=condition.security_enabled,
                        simulation_duration_seconds=duration,
                    )

                    self._runs.append(run)

    # --------------------------------------------------------
    # DESIGN VALIDATION
    # --------------------------------------------------------

    def validate_design(self) -> None:
        """Verify completeness and uniqueness of the run matrix."""

        expected_count = self.config.get_total_runs()

        if len(self._runs) != expected_count:
            raise ExperimentDesignValidationError(
                f"Expected {expected_count} runs, "
                f"generated {len(self._runs)}."
            )

        run_ids = [
            run.run_id
            for run in self._runs
        ]

        if len(run_ids) != len(set(run_ids)):
            raise ExperimentDesignValidationError(
                "Duplicate experiment run identifiers detected."
            )

        expected_combinations = {
            (
                population,
                condition.condition_id,
                repetition,
            )
            for population in self.config.uav_populations
            for condition in self.config.conditions
            for repetition in range(self.config.repetitions)
        }

        actual_combinations = {
            (
                run.population,
                run.condition_id,
                run.repetition,
            )
            for run in self._runs
        }

        if actual_combinations != expected_combinations:
            raise ExperimentDesignValidationError(
                "Experiment run matrix is incomplete or contains "
                "unexpected combinations."
            )

        for run in self._runs:

            if run.population <= 0:
                raise ExperimentDesignValidationError(
                    f"Invalid population in {run.run_id}."
                )

            if not 0 <= run.repetition < self.config.repetitions:
                raise ExperimentDesignValidationError(
                    f"Invalid repetition in {run.run_id}."
                )

            if run.simulation_duration_seconds <= 0:
                raise ExperimentDesignValidationError(
                    f"Invalid simulation duration in {run.run_id}."
                )

    # --------------------------------------------------------
    # RUN ACCESS
    # --------------------------------------------------------

    def get_all_runs(self) -> List[ExperimentRun]:

        return list(self._runs)

    def get_run(
        self,
        run_id: str,
    ) -> ExperimentRun:

        for run in self._runs:

            if run.run_id == run_id:
                return run

        raise ExperimentDesignError(
            f"Experiment run not found: {run_id}"
        )

    def get_runs_by_population(
        self,
        population: int,
    ) -> List[ExperimentRun]:

        return [
            run
            for run in self._runs
            if run.population == population
        ]

    def get_runs_by_condition(
        self,
        condition_id: str,
    ) -> List[ExperimentRun]:

        return [
            run
            for run in self._runs
            if run.condition_id == condition_id
        ]

    def get_runs_by_attack(
        self,
        attack_type: str,
    ) -> List[ExperimentRun]:

        attack_type = attack_type.upper()

        return [
            run
            for run in self._runs
            if run.attack_type == attack_type
        ]

    def get_runs_by_repetition(
        self,
        repetition: int,
    ) -> List[ExperimentRun]:

        return [
            run
            for run in self._runs
            if run.repetition == repetition
        ]

    def get_baseline_runs(self) -> List[ExperimentRun]:

        return [
            run
            for run in self._runs
            if run.attack_type is None
        ]

    def get_attack_runs(self) -> List[ExperimentRun]:

        return [
            run
            for run in self._runs
            if run.attack_type is not None
        ]

    # --------------------------------------------------------
    # DESIGN SUMMARY
    # --------------------------------------------------------

    def get_summary(self) -> Dict[str, Any]:

        condition_counts = {}

        for condition in self.config.conditions:

            condition_counts[condition.condition_id] = len(
                self.get_runs_by_condition(
                    condition.condition_id
                )
            )

        population_counts = {
            str(population): len(
                self.get_runs_by_population(population)
            )
            for population in self.config.uav_populations
        }

        return {
            "experiment_id": self.config.experiment_id,
            "total_runs": len(self._runs),
            "population_levels": list(
                self.config.uav_populations
            ),
            "condition_count": self.config.get_condition_count(),
            "repetitions": self.config.repetitions,
            "baseline_runs": len(self.get_baseline_runs()),
            "attack_runs": len(self.get_attack_runs()),
            "condition_run_counts": condition_counts,
            "population_run_counts": population_counts,
            "validated": True,
        }

    # --------------------------------------------------------
    # EXPORT
    # --------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:

        return {
            "experiment": self.config.to_dict(),
            "design_summary": self.get_summary(),
            "runs": [
                run.to_dict()
                for run in self._runs
            ],
        }


def create_experiment_design(
    config: Optional[ExperimentConfig] = None,
) -> ExperimentDesign:
    """Create and validate an experiment design."""

    return ExperimentDesign(config=config)
