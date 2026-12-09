
"""
SAR-Sec FANET — Experiment Runner

Executes individual runs from the experiment design.

Responsibilities:
- Resolve an experiment run.
- Construct the simulation engine.
- Execute the simulation.
- Capture simulation results.
- Track execution status and errors.
- Preserve experiment metadata.

Attack runs require an engine factory that correctly wires
the AttackAdapter to the same SimulationContext used by the
SimulationEngine.

All execution is restricted to offline simulation.
"""

from __future__ import annotations

import time
import traceback

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional

from experiment.experiment_config import (
    ExperimentConfig,
    create_default_experiment_config,
)

from experiment.experiment_design import (
    ExperimentDesign,
    ExperimentRun,
    create_experiment_design,
)

from simulation.simulation_engine import SimulationEngine


class ExperimentRunnerError(Exception):
    """Base exception for experiment runner errors."""


class ExperimentRunError(ExperimentRunnerError):
    """Raised when an experiment run cannot execute."""


class ExperimentRunStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


@dataclass
class ExperimentRunResult:
    """Stores the outcome of one experiment run."""

    run_id: str
    experiment_id: str
    status: ExperimentRunStatus

    population: int
    condition_id: str
    attack_type: Optional[str]
    repetition: int
    random_seed: int

    started_at: Optional[str] = None
    completed_at: Optional[str] = None

    execution_time_seconds: float = 0.0

    simulation_id: Optional[str] = None
    simulation_status: Optional[str] = None

    simulation_result: Optional[Dict[str, Any]] = None

    error: Optional[str] = None
    traceback_text: Optional[str] = None

    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:

        return {
            "run_id": self.run_id,
            "experiment_id": self.experiment_id,
            "status": self.status.value,
            "population": self.population,
            "condition_id": self.condition_id,
            "attack_type": self.attack_type,
            "repetition": self.repetition,
            "random_seed": self.random_seed,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "execution_time_seconds": self.execution_time_seconds,
            "simulation_id": self.simulation_id,
            "simulation_status": self.simulation_status,
            "simulation_result": self.simulation_result,
            "error": self.error,
            "traceback_text": self.traceback_text,
            "metadata": dict(self.metadata),
        }


class ExperimentRunner:
    """
    Executes individual experiment runs.

    engine_factory:
        Optional callable receiving keyword arguments:
        config, scenario_id, uav_count, repetition,
        security_enabled.

        For attack scenarios, the factory must also configure
        the attack simulator and adapter using the exact same
        SimulationContext as the engine.

    The default factory creates SimulationEngine directly.
    It is suitable for baseline runs, but does not automatically
    configure attack execution.
    """

    def __init__(
        self,
        config: Optional[ExperimentConfig] = None,
        design: Optional[ExperimentDesign] = None,
        engine_factory: Optional[Callable[..., Any]] = None,
        continue_on_error: Optional[bool] = None,
    ) -> None:

        self.config = (
            config
            if config is not None
            else create_default_experiment_config()
        )

        self.config.validate()

        self.design = (
            design
            if design is not None
            else create_experiment_design(self.config)
        )

        if self.design.config.experiment_id != self.config.experiment_id:
            raise ExperimentRunnerError(
                "Experiment design and runner configurations "
                "must have matching experiment IDs."
            )

        self.engine_factory = (
            engine_factory
            if engine_factory is not None
            else SimulationEngine
        )

        self.continue_on_error = (
            self.config.continue_on_error
            if continue_on_error is None
            else continue_on_error
        )

        self._results: Dict[str, ExperimentRunResult] = {}

        self._cancelled = False

    # --------------------------------------------------------
    # ENGINE CONSTRUCTION
    # --------------------------------------------------------

    def _create_engine(
        self,
        run: ExperimentRun,
    ) -> Any:

        if (
            run.attack_type is not None
            and self.engine_factory is SimulationEngine
        ):
            raise ExperimentRunError(
                "Attack execution is not configured. Supply an "
                "engine_factory that wires the appropriate "
                "AttackAdapter to the engine's SimulationContext."
            )

        return self.engine_factory(
            config=self.config.simulation_config,
            scenario_id=run.condition_id,
            uav_count=run.population,
            repetition=run.repetition,
            security_enabled=run.security_enabled,
        )

    # --------------------------------------------------------
    # RESULT EXTRACTION
    # --------------------------------------------------------

    @staticmethod
    def _extract_engine_result(
        engine: Any,
        run: ExperimentRun,
    ) -> Dict[str, Any]:

        if not hasattr(engine, "get_results"):
            raise ExperimentRunError(
                "Simulation engine does not implement get_results()."
            )

        result = engine.get_results()

        if not isinstance(result, dict):
            raise ExperimentRunError(
                "SimulationEngine.get_results() must return a dictionary."
            )

        return dict(result)

    @staticmethod
    def _extract_simulation_id(
        result: Dict[str, Any],
    ) -> Optional[str]:

        simulation_id = result.get("simulation_id")

        if simulation_id is None:

            context = result.get("context")

            if isinstance(context, dict):
                simulation_id = context.get("simulation_id")

            elif context is not None:
                simulation_id = getattr(
                    context,
                    "simulation_id",
                    None,
                )

        return (
            str(simulation_id)
            if simulation_id is not None
            else None
        )

    @staticmethod
    def _extract_simulation_status(
        result: Dict[str, Any],
    ) -> Optional[str]:

        status = result.get("simulation_status")

        if status is None:
            status = result.get("status")

        if status is None:
            context = result.get("context")

            if isinstance(context, dict):
                status = context.get("status")

            elif context is not None:
                status = getattr(context, "status", None)

        if status is None:
            return None

        return str(getattr(status, "value", status))

    # --------------------------------------------------------
    # INDIVIDUAL RUN EXECUTION
    # --------------------------------------------------------

    def run_single(
        self,
        run: ExperimentRun,
    ) -> ExperimentRunResult:

        if not isinstance(run, ExperimentRun):
            raise ExperimentRunError(
                "run must be an ExperimentRun instance."
            )

        if self._cancelled:
            raise ExperimentRunError(
                "Experiment runner has been cancelled."
            )

        if run.run_id in self._results:
            raise ExperimentRunError(
                f"Run has already been registered: {run.run_id}"
            )

        result = ExperimentRunResult(
            run_id=run.run_id,
            experiment_id=run.experiment_id,
            status=ExperimentRunStatus.RUNNING,
            population=run.population,
            condition_id=run.condition_id,
            attack_type=run.attack_type,
            repetition=run.repetition,
            random_seed=run.random_seed,
            started_at=datetime.now(
                timezone.utc
            ).isoformat(),
        )

        self._results[run.run_id] = result

        start_time = time.perf_counter()

        try:

            engine = self._create_engine(run)

            # Execute the simulation.
            engine.run()

            engine_result = self._extract_engine_result(
                engine,
                run,
            )

            simulation_status = (
                self._extract_simulation_status(engine_result)
            )

            result.simulation_id = (
                self._extract_simulation_id(engine_result)
            )

            result.simulation_status = simulation_status

            if simulation_status is not None:

                normalized_status = simulation_status.upper()

                if normalized_status not in (
                    "COMPLETED",
                    "SIMULATIONSTATUS.COMPLETED",
                ):
                    raise ExperimentRunError(
                        "Simulation did not complete successfully: "
                        f"{simulation_status}"
                    )

            elif engine_result.get("success") is False:

                raise ExperimentRunError(
                    "Simulation engine reported unsuccessful execution."
                )

            result.simulation_result = engine_result

            result.status = ExperimentRunStatus.COMPLETED

        except Exception as exc:

            result.status = ExperimentRunStatus.FAILED
            result.error = str(exc)
            result.traceback_text = traceback.format_exc()

            if not self.continue_on_error:
                # Preserve the failed result before propagating.
                raise ExperimentRunError(
                    f"Experiment run {run.run_id} failed: {exc}"
                ) from exc

        finally:

            result.execution_time_seconds = (
                time.perf_counter() - start_time
            )

            result.completed_at = datetime.now(
                timezone.utc
            ).isoformat()

        return result

    # --------------------------------------------------------
    # RUN EXECUTION BY IDENTIFIER
    # --------------------------------------------------------

    def run_by_id(
        self,
        run_id: str,
    ) -> ExperimentRunResult:

        run = self.design.get_run(run_id)

        return self.run_single(run)

    # --------------------------------------------------------
    # RUN EXECUTION BY CONDITION
    # --------------------------------------------------------

    def run_condition(
        self,
        condition_id: str,
    ) -> List[ExperimentRunResult]:

        runs = self.design.get_runs_by_condition(
            condition_id
        )

        if not runs:
            raise ExperimentRunError(
                f"No experiment runs found for {condition_id}."
            )

        results = []

        for run in runs:

            if self._cancelled:
                break

            try:

                results.append(
                    self.run_single(run)
                )

            except ExperimentRunError:

                if not self.continue_on_error:
                    raise

        return results

    # --------------------------------------------------------
    # BASELINE EXECUTION
    # --------------------------------------------------------

    def run_baseline(self) -> List[ExperimentRunResult]:

        runs = self.design.get_baseline_runs()

        results = []

        for run in runs:

            if self._cancelled:
                break

            try:

                results.append(
                    self.run_single(run)
                )

            except ExperimentRunError:

                if not self.continue_on_error:
                    raise

        return results

    # --------------------------------------------------------
    # COMPLETE EXPERIMENT EXECUTION
    # --------------------------------------------------------

    def run_all(self) -> List[ExperimentRunResult]:

        results = []

        for run in self.design.get_all_runs():

            if self._cancelled:
                break

            try:

                results.append(
                    self.run_single(run)
                )

            except ExperimentRunError:

                if not self.continue_on_error:
                    raise

        return results

    # --------------------------------------------------------
    # CANCELLATION
    # --------------------------------------------------------

    def cancel(self) -> None:

        self._cancelled = True

    def is_cancelled(self) -> bool:

        return self._cancelled

    # --------------------------------------------------------
    # RESULT ACCESS
    # --------------------------------------------------------

    def get_results(self) -> List[ExperimentRunResult]:

        return list(self._results.values())

    def get_result(
        self,
        run_id: str,
    ) -> ExperimentRunResult:

        if run_id not in self._results:
            raise ExperimentRunError(
                f"No result registered for run {run_id}."
            )

        return self._results[run_id]

    def get_results_by_status(
        self,
        status: ExperimentRunStatus,
    ) -> List[ExperimentRunResult]:

        return [
            result
            for result in self._results.values()
            if result.status == status
        ]

    # --------------------------------------------------------
    # EXECUTION SUMMARY
    # --------------------------------------------------------

    def get_summary(self) -> Dict[str, Any]:

        results = list(self._results.values())

        completed = sum(
            result.status == ExperimentRunStatus.COMPLETED
            for result in results
        )

        failed = sum(
            result.status == ExperimentRunStatus.FAILED
            for result in results
        )

        running = sum(
            result.status == ExperimentRunStatus.RUNNING
            for result in results
        )

        return {
            "experiment_id": self.config.experiment_id,
            "planned_runs": self.design.get_summary()["total_runs"],
            "executed_runs": len(results),
            "completed_runs": completed,
            "failed_runs": failed,
            "running_runs": running,
            "pending_runs": (
                self.design.get_summary()["total_runs"]
                - len(results)
            ),
            "cancelled": self._cancelled,
            "continue_on_error": self.continue_on_error,
        }

    def to_dict(self) -> Dict[str, Any]:

        return {
            "summary": self.get_summary(),
            "results": [
                result.to_dict()
                for result in self.get_results()
            ],
        }


def create_experiment_runner(
    config: Optional[ExperimentConfig] = None,
    design: Optional[ExperimentDesign] = None,
    engine_factory: Optional[Callable[..., Any]] = None,
) -> ExperimentRunner:

    return ExperimentRunner(
        config=config,
        design=design,
        engine_factory=engine_factory,
    )
