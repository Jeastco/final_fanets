
"""
SAR-Sec FANET — Experiment Manager

Coordinates experimental campaign execution using the actual
ExperimentConfig, ExperimentDesign, and ExperimentRunner APIs.

Responsibilities:
    - Validate the experimental configuration and run matrix.
    - Execute complete or partial experimental campaigns.
    - Track individual run outcomes.
    - Consolidate campaign progress and execution statistics.
    - Support controlled cancellation.
    - Prevent accidental duplicate campaign execution.

All experiments operate in a controlled offline simulation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from threading import RLock
from typing import Any, Dict, List, Optional

from experiment.experiment_config import (
    ExperimentConfig,
    create_default_experiment_config,
)

from experiment.experiment_design import (
    ExperimentDesign,
    ExperimentRun,
    create_experiment_design,
)

from experiment.experiment_runner import (
    ExperimentRunner,
    ExperimentRunStatus,
)


class ExperimentManagerError(RuntimeError):
    """Base exception for experiment manager failures."""


class ExperimentManagerValidationError(ExperimentManagerError):
    """Raised when campaign configuration is invalid."""


class CampaignStatus(str, Enum):
    CREATED = "CREATED"
    VALIDATED = "VALIDATED"
    RUNNING = "RUNNING"
    PARTIALLY_COMPLETED = "PARTIALLY_COMPLETED"
    COMPLETED = "COMPLETED"
    COMPLETED_WITH_ERRORS = "COMPLETED_WITH_ERRORS"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


@dataclass
class CampaignRecord:
    """Campaign-level execution record."""

    experiment_id: str
    experiment_name: str

    status: CampaignStatus = CampaignStatus.CREATED

    planned_runs: int = 0
    completed_runs: int = 0
    failed_runs: int = 0
    cancelled_runs: int = 0
    pending_runs: int = 0
    running_runs: int = 0

    started_at: Optional[str] = None
    completed_at: Optional[str] = None

    error_messages: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "experiment_id": self.experiment_id,
            "experiment_name": self.experiment_name,
            "status": self.status.value,
            "planned_runs": self.planned_runs,
            "completed_runs": self.completed_runs,
            "failed_runs": self.failed_runs,
            "cancelled_runs": self.cancelled_runs,
            "pending_runs": self.pending_runs,
            "running_runs": self.running_runs,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "error_messages": list(self.error_messages),
            "metadata": dict(self.metadata),
        }


class ExperimentManager:
    """
    Manages a complete or partial SAR-Sec experimental campaign.

    Uses the actual public interfaces of:
        ExperimentConfig
        ExperimentDesign
        ExperimentRunner
    """

    def __init__(
        self,
        config: Optional[ExperimentConfig] = None,
        design: Optional[ExperimentDesign] = None,
        runner: Optional[ExperimentRunner] = None,
        continue_on_error: Optional[bool] = None,
    ) -> None:

        self.config = (
            config
            if config is not None
            else create_default_experiment_config()
        )

        self.design = (
            design
            if design is not None
            else create_experiment_design(self.config)
        )

        self.continue_on_error = (
            self.config.continue_on_error
            if continue_on_error is None
            else bool(continue_on_error)
        )

        self._lock = RLock()
        self._cancel_requested = False
        self._results: Dict[str, Any] = {}

        self._validate_components()

        self.runner = runner or ExperimentRunner(
            config=self.config,
            design=self.design,
            continue_on_error=self.continue_on_error,
        )

        if self.runner.config.experiment_id != self.config.experiment_id:
            raise ExperimentManagerValidationError(
                "Runner and manager experiment IDs do not match."
            )

        self.campaign = CampaignRecord(
            experiment_id=self.config.experiment_id,
            experiment_name=self.config.experiment_name,
            planned_runs=len(self.design.get_all_runs()),
            pending_runs=len(self.design.get_all_runs()),
        )

        self._synchronize_results()

    # ---------------------------------------------------------
    # VALIDATION
    # ---------------------------------------------------------

    def _validate_components(self) -> None:
        """Validate configuration and design dependencies."""

        if not isinstance(self.config, ExperimentConfig):
            raise ExperimentManagerValidationError(
                "config must be an ExperimentConfig instance."
            )

        if not isinstance(self.design, ExperimentDesign):
            raise ExperimentManagerValidationError(
                "design must be an ExperimentDesign instance."
            )

        if self.design.config.experiment_id != self.config.experiment_id:
            raise ExperimentManagerValidationError(
                "Experiment design and configuration IDs do not match."
            )

        self.config.validate()

        # validate_design raises an exception on failure.
        # It returns None on success.
        self.design.validate_design()

        runs = self.design.get_all_runs()

        if not runs:
            raise ExperimentManagerValidationError(
                "Experiment design contains no runs."
            )

        if len(runs) != self.config.get_total_runs():
            raise ExperimentManagerValidationError(
                "Experiment design run count does not match configuration."
            )

    def validate_campaign(self) -> Dict[str, Any]:
        """Validate and describe the experimental campaign."""

        with self._lock:

            self._validate_components()

            all_runs = self.design.get_all_runs()
            baseline_runs = self.design.get_baseline_runs()
            attack_runs = self.design.get_attack_runs()

            populations = sorted({
                run.population for run in all_runs
            })

            conditions = sorted({
                run.condition_id for run in all_runs
            })

            report = {
                "valid": True,
                "experiment_id": self.config.experiment_id,
                "experiment_name": self.config.experiment_name,
                "planned_runs": len(all_runs),
                "baseline_runs": len(baseline_runs),
                "attack_runs": len(attack_runs),
                "population_levels": populations,
                "population_count": len(populations),
                "conditions": conditions,
                "condition_count": len(conditions),
                "repetitions": self.config.repetitions,
                "simulation_duration_seconds": (
                    self.config.simulation_config
                    .simulation_duration_seconds
                ),
                "security_enabled_runs": sum(
                    1 for run in all_runs if run.security_enabled
                ),
                "security_disabled_runs": sum(
                    1 for run in all_runs if not run.security_enabled
                ),
            }

            self.campaign.metadata["validation"] = report

            if self.campaign.status == CampaignStatus.CREATED:
                self.campaign.status = CampaignStatus.VALIDATED

            return report

    # ---------------------------------------------------------
    # RESULT SYNCHRONIZATION
    # ---------------------------------------------------------

    @staticmethod
    def _get_result_run_id(result: Any) -> str:
        run_id = getattr(result, "run_id", None)

        if not run_id:
            raise ExperimentManagerError(
                "Runner returned a result without a run_id."
            )

        return str(run_id)

    @staticmethod
    def _normalize_status(result: Any) -> str:
        status = getattr(result, "status", None)

        if hasattr(status, "value"):
            status = status.value

        if status is None:
            raise ExperimentManagerError(
                "Runner returned a result without a status."
            )

        return str(status).upper()

    def _synchronize_results(self) -> None:
        """Synchronize manager results with the runner."""

        runner_results = self.runner.get_results()

        with self._lock:

            for result in runner_results:

                run_id = self._get_result_run_id(result)

                if run_id not in self._results:
                    self._results[run_id] = result

            self._update_campaign_counts()

    def _update_campaign_counts(self) -> None:
        """Recalculate campaign counters from actual run results."""

        counts = {
            status.value: 0
            for status in ExperimentRunStatus
        }

        for result in self._results.values():

            status = self._normalize_status(result)

            if status in counts:
                counts[status] += 1

        self.campaign.completed_runs = counts.get("COMPLETED", 0)
        self.campaign.failed_runs = counts.get("FAILED", 0)
        self.campaign.cancelled_runs = counts.get("CANCELLED", 0)
        self.campaign.running_runs = counts.get("RUNNING", 0)
        self.campaign.pending_runs = max(
            0,
            self.campaign.planned_runs - len(self._results),
        )

    # ---------------------------------------------------------
    # RUN EXECUTION
    # ---------------------------------------------------------

    def _prepare_execution(self) -> None:
        """Prepare a campaign or partial campaign execution."""

        self.validate_campaign()

        with self._lock:

            if self.campaign.status == CampaignStatus.RUNNING:
                raise ExperimentManagerError(
                    "Campaign execution is already in progress."
                )

            if self._cancel_requested:
                raise ExperimentManagerError(
                    "Campaign cancellation has been requested."
                )

            self.campaign.status = CampaignStatus.RUNNING

            if self.campaign.started_at is None:
                self.campaign.started_at = datetime.now(
                    timezone.utc
                ).isoformat()

    def _execute_runs(
        self,
        runs: List[ExperimentRun],
    ) -> List[Any]:
        """Execute selected runs without duplicate execution."""

        self._prepare_execution()

        executed = []

        try:

            for run in runs:

                if self._cancel_requested or self.runner.is_cancelled():
                    break

                with self._lock:
                    if run.run_id in self._results:
                        continue

                try:
                    result = self.runner.run_single(run)

                    with self._lock:
                        self._results[run.run_id] = result

                    executed.append(result)

                except Exception as exc:

                    self._synchronize_results()

                    self.campaign.error_messages.append(
                        f"{run.run_id}: {exc}"
                    )

                    if not self.continue_on_error:
                        raise

            self._synchronize_results()
            self._finalize_campaign_status()

            return executed

        except Exception as exc:

            self._synchronize_results()

            with self._lock:
                self.campaign.status = CampaignStatus.FAILED
                self.campaign.error_messages.append(str(exc))
                self.campaign.completed_at = datetime.now(
                    timezone.utc
                ).isoformat()

            raise ExperimentManagerError(
                f"Experimental execution failed: {exc}"
            ) from exc

    def run_campaign(self) -> List[Any]:
        """Execute all outstanding experimental runs."""

        all_runs = self.design.get_all_runs()

        return self._execute_runs(all_runs)

    def run_baseline(self) -> List[Any]:
        """Execute outstanding baseline runs only."""

        runs = self.design.get_baseline_runs()

        return self._execute_runs(runs)

    def run_condition(
        self,
        condition_id: str,
    ) -> List[Any]:
        """Execute outstanding runs for one experimental condition."""

        if not isinstance(condition_id, str) or not condition_id.strip():
            raise ExperimentManagerValidationError(
                "condition_id must be a non-empty string."
            )

        runs = self.design.get_runs_by_condition(condition_id)

        if not runs:
            raise ExperimentManagerValidationError(
                f"Unknown experimental condition: {condition_id}"
            )

        return self._execute_runs(runs)

    def run_population(
        self,
        population: int,
    ) -> List[Any]:
        """Execute outstanding runs for one UAV population."""

        runs = self.design.get_runs_by_population(population)

        if not runs:
            raise ExperimentManagerValidationError(
                f"Unknown UAV population: {population}"
            )

        return self._execute_runs(runs)

    # ---------------------------------------------------------
    # CAMPAIGN STATUS
    # ---------------------------------------------------------

    def _finalize_campaign_status(self) -> None:
        """Determine the campaign status from actual run outcomes."""

        self._synchronize_results()

        with self._lock:

            if self._cancel_requested or self.runner.is_cancelled():

                self.campaign.status = CampaignStatus.CANCELLED

            elif self.campaign.failed_runs > 0:

                if self.campaign.pending_runs == 0:
                    self.campaign.status = (
                        CampaignStatus.COMPLETED_WITH_ERRORS
                    )
                else:
                    self.campaign.status = CampaignStatus.PARTIALLY_COMPLETED

            elif self.campaign.pending_runs == 0:

                self.campaign.status = CampaignStatus.COMPLETED

            elif len(self._results) > 0:

                self.campaign.status = CampaignStatus.PARTIALLY_COMPLETED

            else:

                self.campaign.status = CampaignStatus.VALIDATED

            if self.campaign.status in {
                CampaignStatus.COMPLETED,
                CampaignStatus.COMPLETED_WITH_ERRORS,
                CampaignStatus.CANCELLED,
                CampaignStatus.FAILED,
            }:
                self.campaign.completed_at = datetime.now(
                    timezone.utc
                ).isoformat()

    def cancel_campaign(self) -> None:
        """
        Request cancellation.

        The runner is asked to stop before starting additional runs.
        An already executing simulation is not forcibly terminated.
        """

        with self._lock:

            self._cancel_requested = True
            self.runner.cancel()

            self.campaign.metadata["cancellation_requested_at"] = (
                datetime.now(timezone.utc).isoformat()
            )

            if self.campaign.status != CampaignStatus.COMPLETED:
                self.campaign.status = CampaignStatus.CANCELLED

    def get_status(self) -> CampaignStatus:
        with self._lock:
            return self.campaign.status

    def get_campaign_summary(self) -> Dict[str, Any]:
        """Return consolidated campaign and runner statistics."""

        self._synchronize_results()

        with self._lock:

            completed = self.campaign.completed_runs
            failed = self.campaign.failed_runs
            cancelled = self.campaign.cancelled_runs

            finished = completed + failed + cancelled

            return {
                "campaign": self.campaign.to_dict(),
                "runner": self.runner.get_summary(),
                "result_count": len(self._results),
                "finished_runs": finished,
                "progress_percentage": (
                    finished / self.campaign.planned_runs * 100
                    if self.campaign.planned_runs
                    else 0.0
                ),
            }

    # ---------------------------------------------------------
    # RESULT ACCESS
    # ---------------------------------------------------------

    def get_results(self) -> List[Any]:
        """Return all manager-held run results."""

        self._synchronize_results()

        with self._lock:
            return list(self._results.values())

    def get_result(self, run_id: str) -> Any:

        self._synchronize_results()

        with self._lock:

            if run_id not in self._results:
                raise ExperimentManagerError(
                    f"No result found for run: {run_id}"
                )

            return self._results[run_id]

    def get_results_by_status(
        self,
        status: ExperimentRunStatus,
    ) -> List[Any]:

        if not isinstance(status, ExperimentRunStatus):
            raise ExperimentManagerValidationError(
                "status must be an ExperimentRunStatus value."
            )

        self._synchronize_results()

        with self._lock:
            return [
                result
                for result in self._results.values()
                if self._normalize_status(result) == status.value
            ]

    # ---------------------------------------------------------
    # SERIALIZATION
    # ---------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the campaign and its execution results."""

        results = self.get_results()

        serialized_results = []

        for result in results:

            if hasattr(result, "to_dict"):
                serialized_results.append(result.to_dict())

            else:
                serialized_results.append({
                    "run_id": self._get_result_run_id(result),
                    "status": self._normalize_status(result),
                })

        return {
            "campaign": self.campaign.to_dict(),
            "summary": self.get_campaign_summary(),
            "results": serialized_results,
        }


def create_experiment_manager(
    config: Optional[ExperimentConfig] = None,
    continue_on_error: Optional[bool] = None,
) -> ExperimentManager:
    """Create a manager with a validated experiment design."""

    configuration = (
        config
        if config is not None
        else create_default_experiment_config()
    )

    design = create_experiment_design(configuration)

    return ExperimentManager(
        config=configuration,
        design=design,
        continue_on_error=continue_on_error,
    )
