"""
SAR-Sec FANET — Experiment Tracker

Maintains an auditable record of experimental campaign runs.

Tracks:
    - Run identification and configuration
    - Execution status and timestamps
    - Random seeds and experimental conditions
    - Run duration and errors
    - Result metadata

This module does not execute simulations.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from threading import RLock
from typing import Any, Dict, List, Optional


class ExperimentTrackerError(RuntimeError):
    """Base exception for experiment tracking errors."""


class ExperimentTrackerValidationError(ExperimentTrackerError):
    """Raised when tracking data is invalid."""


class TrackedRunStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


def utc_timestamp() -> str:
    """Return an ISO-8601 UTC timestamp."""

    return datetime.now(timezone.utc).isoformat()


@dataclass
class TrackedExperimentRun:
    """Auditable tracking record for one experimental run."""

    run_id: str
    experiment_id: str

    population: int
    condition_id: str
    attack_type: Optional[str]

    repetition: int
    random_seed: int
    security_enabled: bool

    status: TrackedRunStatus = TrackedRunStatus.PENDING

    created_at: str = field(default_factory=utc_timestamp)
    started_at: Optional[str] = None
    completed_at: Optional[str] = None

    execution_time_seconds: Optional[float] = None

    simulation_id: Optional[str] = None
    simulation_status: Optional[str] = None

    error_message: Optional[str] = None

    result_reference: Optional[str] = None

    metadata: Dict[str, Any] = field(default_factory=dict)

    def validate(self) -> None:
        """Validate the tracking record."""

        if not isinstance(self.run_id, str) or not self.run_id.strip():
            raise ExperimentTrackerValidationError(
                "run_id must be a non-empty string."
            )

        if not isinstance(self.experiment_id, str) or not self.experiment_id.strip():
            raise ExperimentTrackerValidationError(
                "experiment_id must be a non-empty string."
            )

        if (
            isinstance(self.population, bool)
            or not isinstance(self.population, int)
            or self.population <= 0
        ):
            raise ExperimentTrackerValidationError(
                "population must be a positive integer."
            )

        if not isinstance(self.condition_id, str) or not self.condition_id.strip():
            raise ExperimentTrackerValidationError(
                "condition_id must be a non-empty string."
            )

        if (
            isinstance(self.repetition, bool)
            or not isinstance(self.repetition, int)
            or self.repetition < 0
        ):
            raise ExperimentTrackerValidationError(
                "repetition must be a non-negative integer."
            )

        if (
            isinstance(self.random_seed, bool)
            or not isinstance(self.random_seed, int)
            or self.random_seed < 0
        ):
            raise ExperimentTrackerValidationError(
                "random_seed must be a non-negative integer."
            )

        if not isinstance(self.security_enabled, bool):
            raise ExperimentTrackerValidationError(
                "security_enabled must be a boolean."
            )

        if not isinstance(self.status, TrackedRunStatus):
            raise ExperimentTrackerValidationError(
                "status must be a TrackedRunStatus value."
            )

        if self.execution_time_seconds is not None:
            if (
                isinstance(self.execution_time_seconds, bool)
                or not isinstance(self.execution_time_seconds, (int, float))
                or self.execution_time_seconds < 0
            ):
                raise ExperimentTrackerValidationError(
                    "execution_time_seconds must be non-negative."
                )

        if not isinstance(self.metadata, dict):
            raise ExperimentTrackerValidationError(
                "metadata must be a dictionary."
            )

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the tracking record."""

        return {
            "run_id": self.run_id,
            "experiment_id": self.experiment_id,
            "population": self.population,
            "condition_id": self.condition_id,
            "attack_type": self.attack_type,
            "repetition": self.repetition,
            "random_seed": self.random_seed,
            "security_enabled": self.security_enabled,
            "status": self.status.value,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "execution_time_seconds": self.execution_time_seconds,
            "simulation_id": self.simulation_id,
            "simulation_status": self.simulation_status,
            "error_message": self.error_message,
            "result_reference": self.result_reference,
            "metadata": dict(self.metadata),
        }


class ExperimentTracker:
    """
    Tracks the lifecycle of experiment runs.

    Run identity is unique within a tracker. Status transitions
    are validated to prevent accidental overwriting of completed
    or failed runs.
    """

    ALLOWED_TRANSITIONS = {
        TrackedRunStatus.PENDING: {
            TrackedRunStatus.RUNNING,
            TrackedRunStatus.CANCELLED,
        },
        TrackedRunStatus.RUNNING: {
            TrackedRunStatus.COMPLETED,
            TrackedRunStatus.FAILED,
            TrackedRunStatus.CANCELLED,
        },
        TrackedRunStatus.COMPLETED: set(),
        TrackedRunStatus.FAILED: set(),
        TrackedRunStatus.CANCELLED: set(),
    }

    def __init__(self, experiment_id: Optional[str] = None) -> None:

        if experiment_id is not None:
            if not isinstance(experiment_id, str) or not experiment_id.strip():
                raise ExperimentTrackerValidationError(
                    "experiment_id must be a non-empty string."
                )

        self.experiment_id = experiment_id

        self._runs: Dict[str, TrackedExperimentRun] = {}
        self._lock = RLock()

    def register_run(
        self,
        run: TrackedExperimentRun,
    ) -> TrackedExperimentRun:
        """Register a new experimental run."""

        if not isinstance(run, TrackedExperimentRun):
            raise ExperimentTrackerValidationError(
                "run must be a TrackedExperimentRun instance."
            )

        run.validate()

        with self._lock:

            if self.experiment_id is not None:
                if run.experiment_id != self.experiment_id:
                    raise ExperimentTrackerValidationError(
                        "Run belongs to a different experiment."
                    )

            if run.run_id in self._runs:
                raise ExperimentTrackerError(
                    f"Run already registered: {run.run_id}"
                )

            self._runs[run.run_id] = run

            return run

    def register_runs(
        self,
        runs: List[TrackedExperimentRun],
    ) -> int:
        """Register a batch of runs atomically."""

        if not isinstance(runs, list):
            raise ExperimentTrackerValidationError(
                "runs must be supplied as a list."
            )

        run_ids = set()

        for run in runs:

            if not isinstance(run, TrackedExperimentRun):
                raise ExperimentTrackerValidationError(
                    "Every item must be a TrackedExperimentRun."
                )

            run.validate()

            if run.run_id in run_ids:
                raise ExperimentTrackerError(
                    f"Duplicate run in batch: {run.run_id}"
                )

            run_ids.add(run.run_id)

            if (
                self.experiment_id is not None
                and run.experiment_id != self.experiment_id
            ):
                raise ExperimentTrackerValidationError(
                    f"Run {run.run_id} belongs to another experiment."
                )

        with self._lock:

            existing = run_ids.intersection(self._runs)

            if existing:
                raise ExperimentTrackerError(
                    f"Runs already registered: {sorted(existing)}"
                )

            for run in runs:
                self._runs[run.run_id] = run

        return len(runs)

    def transition_status(
        self,
        run_id: str,
        new_status: TrackedRunStatus,
        error_message: Optional[str] = None,
        simulation_id: Optional[str] = None,
        simulation_status: Optional[str] = None,
        execution_time_seconds: Optional[float] = None,
        result_reference: Optional[str] = None,
    ) -> TrackedExperimentRun:
        """Apply a validated run-status transition."""

        if not isinstance(new_status, TrackedRunStatus):
            raise ExperimentTrackerValidationError(
                "new_status must be a TrackedRunStatus value."
            )

        with self._lock:

            run = self._get_run_unlocked(run_id)

            allowed = self.ALLOWED_TRANSITIONS[run.status]

            if new_status not in allowed:
                raise ExperimentTrackerError(
                    f"Invalid transition for {run_id}: "
                    f"{run.status.value} -> {new_status.value}"
                )

            now = utc_timestamp()

            if new_status == TrackedRunStatus.RUNNING:
                run.started_at = now

            if new_status in {
                TrackedRunStatus.COMPLETED,
                TrackedRunStatus.FAILED,
                TrackedRunStatus.CANCELLED,
            }:
                run.completed_at = now

            if error_message is not None:
                run.error_message = str(error_message)

            if simulation_id is not None:
                run.simulation_id = str(simulation_id)

            if simulation_status is not None:
                run.simulation_status = str(simulation_status)

            if execution_time_seconds is not None:
                if (
                    isinstance(execution_time_seconds, bool)
                    or not isinstance(execution_time_seconds, (int, float))
                    or execution_time_seconds < 0
                ):
                    raise ExperimentTrackerValidationError(
                        "execution_time_seconds must be non-negative."
                    )

                run.execution_time_seconds = float(execution_time_seconds)

            if result_reference is not None:
                run.result_reference = str(result_reference)

            run.status = new_status

            return run

    def start_run(self, run_id: str) -> TrackedExperimentRun:
        return self.transition_status(
            run_id,
            TrackedRunStatus.RUNNING,
        )

    def complete_run(
        self,
        run_id: str,
        simulation_id: Optional[str] = None,
        execution_time_seconds: Optional[float] = None,
        result_reference: Optional[str] = None,
    ) -> TrackedExperimentRun:
        return self.transition_status(
            run_id,
            TrackedRunStatus.COMPLETED,
            simulation_id=simulation_id,
            simulation_status="COMPLETED",
            execution_time_seconds=execution_time_seconds,
            result_reference=result_reference,
        )

    def fail_run(
        self,
        run_id: str,
        error_message: str,
        simulation_id: Optional[str] = None,
        execution_time_seconds: Optional[float] = None,
    ) -> TrackedExperimentRun:
        return self.transition_status(
            run_id,
            TrackedRunStatus.FAILED,
            error_message=error_message,
            simulation_id=simulation_id,
            simulation_status="FAILED",
            execution_time_seconds=execution_time_seconds,
        )

    def cancel_run(
        self,
        run_id: str,
        reason: Optional[str] = None,
    ) -> TrackedExperimentRun:
        return self.transition_status(
            run_id,
            TrackedRunStatus.CANCELLED,
            error_message=reason,
            simulation_status="CANCELLED",
        )

    def _get_run_unlocked(self, run_id: str) -> TrackedExperimentRun:
        try:
            return self._runs[run_id]
        except KeyError as exc:
            raise ExperimentTrackerError(
                f"Unknown run ID: {run_id}"
            ) from exc

    def get_run(self, run_id: str) -> TrackedExperimentRun:
        with self._lock:
            return self._get_run_unlocked(run_id)

    def get_runs(
        self,
        status: Optional[TrackedRunStatus] = None,
        condition_id: Optional[str] = None,
        population: Optional[int] = None,
        repetition: Optional[int] = None,
    ) -> List[TrackedExperimentRun]:
        """Retrieve runs using optional filters."""

        with self._lock:

            results = list(self._runs.values())

            if status is not None:
                results = [
                    run for run in results
                    if run.status == status
                ]

            if condition_id is not None:
                results = [
                    run for run in results
                    if run.condition_id == condition_id
                ]

            if population is not None:
                results = [
                    run for run in results
                    if run.population == population
                ]

            if repetition is not None:
                results = [
                    run for run in results
                    if run.repetition == repetition
                ]

            return list(results)

    def get_progress(self) -> Dict[str, Any]:
        """Calculate experiment execution progress."""

        with self._lock:

            counts = {
                status.value: 0
                for status in TrackedRunStatus
            }

            for run in self._runs.values():
                counts[run.status.value] += 1

            total = len(self._runs)
            finished = (
                counts["COMPLETED"]
                + counts["FAILED"]
                + counts["CANCELLED"]
            )

            return {
                "experiment_id": self.experiment_id,
                "total_registered": total,
                "pending": counts["PENDING"],
                "running": counts["RUNNING"],
                "completed": counts["COMPLETED"],
                "failed": counts["FAILED"],
                "cancelled": counts["CANCELLED"],
                "finished": finished,
                "progress_percentage": (
                    finished / total * 100 if total else 0.0
                ),
            }

    def get_summary(self) -> Dict[str, Any]:
        """Return status counts and execution-time statistics."""

        with self._lock:

            progress = self.get_progress()

            durations = [
                run.execution_time_seconds
                for run in self._runs.values()
                if run.execution_time_seconds is not None
            ]

            progress["execution_time_seconds"] = {
                "count": len(durations),
                "total": sum(durations),
                "mean": (
                    sum(durations) / len(durations)
                    if durations else None
                ),
                "minimum": min(durations) if durations else None,
                "maximum": max(durations) if durations else None,
            }

            progress["conditions"] = {}

            for run in self._runs.values():

                condition = progress["conditions"].setdefault(
                    run.condition_id,
                    {
                        "total": 0,
                        "completed": 0,
                        "failed": 0,
                        "cancelled": 0,
                        "pending": 0,
                        "running": 0,
                    },
                )

                condition["total"] += 1
                condition[run.status.value.lower()] += 1

            return progress

    def export_records(self) -> List[Dict[str, Any]]:
        """Return all tracking records as serializable dictionaries."""

        with self._lock:
            return [
                run.to_dict()
                for run in self._runs.values()
            ]

    def clear(self) -> None:
        """Clear all tracked records."""

        with self._lock:
            self._runs.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._runs)


def create_experiment_tracker(
    experiment_id: Optional[str] = None,
) -> ExperimentTracker:
    """Create an experiment tracker."""

    return ExperimentTracker(experiment_id=experiment_id)